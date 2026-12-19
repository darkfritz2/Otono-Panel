// The database users of suspended accounts (docs/DATABASES.md): locked with the account, opened with it.

package worker

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
)

// databaseLocks makes the database users of an account match its state: action lock, unlock or forget
// (agent account.dblock).
func (w *Worker) databaseLocks(endpoint string, accountID int64, action string) error {
	payload := map[string]any{"account": fmt.Sprintf("a%d", accountID), "action": action}
	if action == "lock" {
		// Only databases that were made: one that could not be may name somebody else's user. Never
		// the panel's own user, whatever a record says.
		rows, err := w.Store.DB.Query(`SELECT username,engine='postgres' FROM account_databases WHERE account_id=? AND status IN ('active','renaming')
			UNION SELECT db_user,0 FROM app_services WHERE account_id=?
			UNION SELECT username,0 FROM account_database_users WHERE account_id=?
			EXCEPT SELECT SUBSTRING_INDEX(CURRENT_USER(),'@',1),0`, accountID, accountID, accountID)
		if err != nil {
			return err
		}
		defer rows.Close()
		users, roles := []string{}, []string{}
		for rows.Next() {
			var name string
			var postgres bool
			if err := rows.Scan(&name, &postgres); err != nil {
				return err
			}
			switch {
			case name == "":
			case postgres:
				roles = append(roles, name)
			default:
				users = append(users, name)
			}
		}
		if err := rows.Err(); err != nil {
			return err
		}
		hosts, err := w.remoteDatabaseHosts(accountID)
		if err != nil {
			return err
		}
		payload["users"], payload["roles"], payload["hosts"] = users, roles, hosts
	}
	_, err := w.Agent.Call(endpoint, "account.dblock", payload)
	return err
}

// remoteDatabaseHosts are the hosts the account's databases may be used from, besides the server.
func (w *Worker) remoteDatabaseHosts(accountID int64) ([]string, error) {
	rows, err := w.Store.DB.Query("SELECT remote_hosts FROM account_databases WHERE account_id=?", accountID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	all := []string{}
	for rows.Next() {
		var raw []byte
		var hosts []string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(raw, &hosts)
		all = append(all, hosts...)
	}
	return all, rows.Err()
}

// queueDatabaseLocks queues a job for the locks before a job changes the account's status: a panel
// restart in between would leave them wrong, and the same suspend or unsuspend is refused then.
func (w *Worker) queueDatabaseLocks(accountID int64, action string) int64 {
	if action == "forget" {
		return 0
	}
	res, err := w.Store.DB.Exec("INSERT INTO jobs(type,status,payload) VALUES ('account.dblock','queued',JSON_OBJECT('accountId',?))", accountID)
	if err != nil {
		log.Printf("database users of account %d: %v", accountID, err)
		return 0
	}
	id, _ := res.LastInsertId()
	return id
}

// databaseLocksNow runs it as a step of another job. The queued job goes when that went well; else it
// says so on the Jobs page, where it can be tried again.
func (w *Worker) databaseLocksNow(endpoint string, accountID int64, action string, queued int64) string {
	err := w.databaseLocks(endpoint, accountID, action)
	if err == nil {
		_, _ = w.Store.DB.Exec("DELETE FROM jobs WHERE id=? AND status='queued'", queued)
		return ""
	}
	log.Printf("database users of account %d (%s): %v", accountID, action, err)
	return "database users (" + action + "): " + err.Error()
}

// relockDatabases runs after a job that can make a database user, or one for another host: the
// account may have been suspended since.
func (w *Worker) relockDatabases(endpoint string, databaseID int64) {
	var accountID int64
	if w.Store.DB.QueryRow("SELECT a.id FROM accounts a JOIN account_databases d ON d.account_id=a.id WHERE d.id=? AND a.status='suspended'", databaseID).Scan(&accountID) == nil {
		_ = w.databaseLocksNow(endpoint, accountID, "lock", w.queueDatabaseLocks(accountID, "lock"))
	}
}

// jobAccountDBLock makes the locks match what the account is now. It may run twice.
func (w *Worker) jobAccountDBLock(j *job) {
	var endpoint, status string
	err := w.Store.DB.QueryRow("SELECT n.endpoint,a.status FROM accounts a JOIN nodes n ON n.id=a.node_id WHERE a.id=?", j.payload.AccountID).Scan(&endpoint, &status)
	if errors.Is(err, sql.ErrNoRows) {
		j.finish("completed", "account already deleted")
		return
	}
	if err == nil {
		switch status {
		case "suspended":
			err = w.databaseLocks(endpoint, j.payload.AccountID, "lock")
		case "active":
			err = w.databaseLocks(endpoint, j.payload.AccountID, "unlock")
		}
	}
	if err != nil {
		j.fail(err.Error())
		return
	}
	j.done()
}
