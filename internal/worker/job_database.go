// Jobs on an account's databases.

package worker

import (
	"encoding/json"
)

// jobDatabaseRemoteService opens or closes MariaDB to other hosts.
func (w *Worker) jobDatabaseRemoteService(j *job) {
	var endpoint string
	if err := w.Store.DB.QueryRow("SELECT endpoint FROM nodes ORDER BY id LIMIT 1").Scan(&endpoint); err != nil {
		j.fail(err.Error())
		return
	}
	if _, err := w.Agent.Call(endpoint, "database.remote-service", map[string]any{"enabled": j.payload.Enabled}); err != nil {
		j.fail(err.Error())
		return
	}
	j.done()
}

// jobDatabaseCreate creates a database and its user.
func (w *Worker) jobDatabaseCreate(j *job) {
	var name, username, status, engine, charset string
	var remote []byte
	// For this job type the payload's accountId holds the account_databases row id
	// (the API queues it under that key).
	if err := w.Store.DB.QueryRow("SELECT name,username,status,engine,charset,remote_hosts FROM account_databases WHERE id=?", j.payload.AccountID).Scan(&name, &username, &status, &engine, &charset, &remote); err != nil {
		j.fail(err.Error())
		return
	}
	var nodeEndpoint string
	if err := w.Store.DB.QueryRow(`SELECT n.endpoint FROM account_databases d JOIN nodes n ON n.id=(SELECT node_id FROM accounts WHERE id=d.account_id) WHERE d.id=?`, j.payload.AccountID).Scan(&nodeEndpoint); err != nil {
		j.fail(err.Error())
		return
	}
	var password string
	var rawPayload map[string]any
	_ = json.Unmarshal(j.raw, &rawPayload)
	password, _ = rawPayload["password"].(string)
	var hosts []string
	_ = json.Unmarshal(remote, &hosts)
	if _, err := w.Agent.Call(nodeEndpoint, "database.create", map[string]any{"name": name, "username": username, "password": password, "engine": engine, "charset": charset, "remoteHosts": hosts}); err != nil {
		j.fail(err.Error())
		return
	}
	_, _ = w.Store.DB.Exec("UPDATE account_databases SET status='active' WHERE id=?", j.payload.AccountID)
	j.done()
}

// jobDatabaseDelete drops a database and its user, then the row.
func (w *Worker) jobDatabaseDelete(j *job) {
	var name, username, engine string
	var remote []byte
	if err := w.Store.DB.QueryRow("SELECT name,username,engine,remote_hosts FROM account_databases WHERE id=?", j.payload.DatabaseID).Scan(&name, &username, &engine, &remote); err != nil {
		j.fail(err.Error())
		return
	}
	var endpoint string
	if err := w.Store.DB.QueryRow(`SELECT n.endpoint FROM account_databases d JOIN nodes n ON n.id=(SELECT node_id FROM accounts WHERE id=d.account_id) WHERE d.id=?`, j.payload.DatabaseID).Scan(&endpoint); err != nil {
		j.fail(err.Error())
		return
	}
	var hosts []string
	_ = json.Unmarshal(remote, &hosts)
	if _, err := w.Agent.Call(endpoint, "database.delete", map[string]any{"name": name, "username": username, "engine": engine, "remoteHosts": hosts}); err != nil {
		j.fail(err.Error())
		return
	}
	_, _ = w.Store.DB.Exec("DELETE FROM account_databases WHERE id=?", j.payload.DatabaseID)
	j.done()
}

// jobDatabasePassword changes a database user's password.
func (w *Worker) jobDatabasePassword(j *job) {
	var name, username, engine string
	var remote []byte
	if err := w.Store.DB.QueryRow("SELECT name,username,engine,remote_hosts FROM account_databases WHERE id=?", j.payload.DatabaseID).Scan(&name, &username, &engine, &remote); err != nil {
		j.fail(err.Error())
		return
	}
	var endpoint string
	if err := w.Store.DB.QueryRow(`SELECT n.endpoint FROM account_databases d JOIN nodes n ON n.id=(SELECT node_id FROM accounts WHERE id=d.account_id) WHERE d.id=?`, j.payload.DatabaseID).Scan(&endpoint); err != nil {
		j.fail(err.Error())
		return
	}
	var hosts []string
	_ = json.Unmarshal(remote, &hosts)
	if _, err := w.Agent.Call(endpoint, "database.password", map[string]any{"name": name, "username": username, "password": j.payload.Password, "engine": engine, "remoteHosts": hosts}); err != nil {
		j.fail(err.Error())
		return
	}
	j.done()
}

// jobDatabaseRemote sets the hosts a database user may connect from.
func (w *Worker) jobDatabaseRemote(j *job) {
	var name, username, engine string
	if err := w.Store.DB.QueryRow("SELECT name,username,engine FROM account_databases WHERE id=?", j.payload.DatabaseID).Scan(&name, &username, &engine); err != nil {
		j.fail(err.Error())
		return
	}
	var endpoint string
	if err := w.Store.DB.QueryRow(`SELECT n.endpoint FROM account_databases d JOIN nodes n ON n.id=(SELECT node_id FROM accounts WHERE id=d.account_id) WHERE d.id=?`, j.payload.DatabaseID).Scan(&endpoint); err != nil {
		j.fail(err.Error())
		return
	}
	if _, err := w.Agent.Call(endpoint, "database.remote", map[string]any{"name": name, "username": username, "password": j.payload.Password, "engine": engine, "remoteHosts": j.payload.RemoteHosts}); err != nil {
		j.fail(err.Error())
		return
	}
	j.done()
}
