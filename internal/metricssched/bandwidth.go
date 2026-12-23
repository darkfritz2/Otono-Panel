package metricssched

// Accounts over their monthly bandwidth are suspended, when the administrator chose that
// (docs/SERVER_ADMIN.md), and come back when they are below it again.

import (
	"database/sql"
	"encoding/json"
	"fmt"

	"otonopanel/v3/internal/store"
)

// overBandwidth marks these suspensions: only an account that has exactly this reason comes back by itself.
const overBandwidth = "Over its monthly bandwidth"

// applyBandwidth queues the suspend or unsuspend that the last count asks for. An account in any
// other state than active or suspended has a job of its own running: the next count sees to it.
func applyBandwidth(db *sql.DB, accountID int64, over bool) error {
	s := &store.Store{DB: db}
	over = over && s.TweakBool("accounts.suspend_over_bandwidth")
	action, from, to := "unsuspend", "suspended", "unsuspending"
	where := " AND suspend_reason=? AND prevent_unsuspend=0" // the reason goes when the unsuspend has worked (job_account.go)
	if over {
		action, from, to, where = "suspend", "active", "suspending", " AND ?<>''"
	}
	tx, err := db.Begin() // the state and its job together: a state without a job would stay for ever
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.Exec("UPDATE accounts SET status=?,suspend_reason=?,updated_at=UTC_TIMESTAMP(3) WHERE id=? AND status=?"+where, to, overBandwidth, accountID, from, overBandwidth)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil
	}
	var username, home, domain string
	if err := tx.QueryRow("SELECT username,home_dir,domain FROM accounts WHERE id=?", accountID).Scan(&username, &home, &domain); err != nil {
		return err
	}
	job, _ := json.Marshal(map[string]any{"accountId": accountID, "username": username, "homeDir": home, "domain": domain, "previousStatus": from})
	if _, err := tx.Exec("INSERT INTO jobs(type,status,payload) VALUES (?,'queued',?)", "account."+action, string(job)); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return s.Audit(0, "system", "account."+action, "account", fmt.Sprint(accountID), map[string]any{"reason": overBandwidth})
}
