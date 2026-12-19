// Changing an account's user name.

package worker

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// jobAccountRename gives a suspended account another user name and home (agent account_rename.go).
// The API queues it between a suspend and an unsuspend, which applies every site again. It may run
// twice: the agent finishes what it had begun, or repeats its answer when it was done.
func (w *Worker) jobAccountRename(j *job) {
	id, newName := j.payload.AccountID, j.payload.Username
	var endpoint, username, home, domain, status string
	if err := w.Store.DB.QueryRow(`SELECT n.endpoint,a.username,a.home_dir,a.domain,a.status FROM accounts a JOIN nodes n ON n.id=a.node_id WHERE a.id=?`, id).Scan(&endpoint, &username, &home, &domain, &status); err != nil {
		j.fail(err.Error())
		return
	}
	if username == newName {
		j.done() // a run that a panel restart cut off after it was saved
		return
	}
	// refused: nothing changed on the server, so the new name is free again.
	refused := func(message string) {
		if j.payload.Reserved {
			_, _ = w.Store.DB.Exec("DELETE FROM account_former_names WHERE username=? AND account_id=?", newName, id)
		}
		j.fail(message)
	}
	// unfinished: the server may have the new name already. An unsuspend would look for the old one.
	unfinished := func(message string) {
		_, _ = w.Store.DB.Exec(`UPDATE jobs SET status='failed',finished_at=UTC_TIMESTAMP(3),error='the rename before this job is not finished: retry that one on the Jobs page, then unsuspend the account' WHERE type='account.unsuspend' AND status='queued' AND JSON_VALUE(payload,'$.accountId')=?`, id)
		j.fail("the rename is not finished; retry this job, then unsuspend the account: " + message)
	}
	if status != "suspended" {
		refused("the account could not be suspended for the rename (see the job before this one)")
		return
	}
	var taken int
	if err := w.Store.DB.QueryRow("SELECT COUNT(*) FROM accounts WHERE username=?", newName).Scan(&taken); err != nil || taken > 0 {
		refused("another account has this name")
		return
	}
	ftp := []map[string]any{}
	rows, err := w.Store.DB.Query("SELECT username,home_dir FROM ftp_accounts WHERE account_id=?", id)
	if err != nil {
		j.fail(err.Error())
		return
	}
	for rows.Next() {
		var login, dir string
		if err = rows.Scan(&login, &dir); err != nil {
			break
		}
		ftp = append(ftp, map[string]any{"login": login, "home": dir})
	}
	rows.Close()
	if err != nil || rows.Err() != nil {
		j.fail("FTP logins: " + fmt.Sprint(err, rows.Err()))
		return
	}
	result, err := w.Agent.Call(endpoint, "account.rename", map[string]any{"username": username, "newUsername": newName, "homeDir": home, "ftp": ftp})
	if err != nil && strings.Contains(err.Error(), "not renamed: ") { // the agent's word for it
		refused(err.Error())
		return
	}
	if err != nil {
		unfinished(err.Error())
		return
	}
	newHome, _ := result["homeDir"].(string)
	if err := w.saveRename(id, username, newName, home, newHome, domain); err != nil {
		unfinished("the account is " + newName + " on the server, but the panel could not save it: " + err.Error())
		return
	}
	notes := []string{}
	for _, warning := range anyList(result["warnings"]) {
		notes = append(notes, fmt.Sprint(warning))
	}
	// Pipe forwarders hold the script's path and the user, Web Disk was taken down.
	for _, query := range []string{
		`INSERT INTO jobs(type,status,payload) SELECT 'mail.forwarder','queued',JSON_OBJECT('forwarderId',f.id) FROM mail_forwarders f JOIN mail_domains m ON m.id=f.domain_id WHERE m.account_id=? AND f.destination LIKE '|%'`,
		`INSERT INTO jobs(type,status,payload) SELECT 'webdisk.sync','queued',JSON_OBJECT('accountId',account_id) FROM webdisk_accounts WHERE account_id=? GROUP BY account_id`,
	} {
		if _, err := w.Store.DB.Exec(query, id); err != nil {
			notes = append(notes, err.Error())
		}
	}
	// The backups until now are under the old name and no longer the account's: make one.
	if res, err := w.Store.DB.Exec("INSERT INTO backups(account_id,type,kind,status) SELECT ?,'account','full','queued' FROM DUAL WHERE EXISTS (SELECT 1 FROM backups WHERE former_account_id=? AND account_id IS NULL AND username=?)", id, id, username); err == nil {
		if n, _ := res.RowsAffected(); n > 0 {
			backup, _ := res.LastInsertId()
			_, _ = w.Store.DB.Exec("INSERT INTO jobs(type,status,payload) VALUES ('backup.create','queued',JSON_OBJECT('backupId',?,'snapshot',TRUE,'incremental',FALSE))", backup)
		}
	}
	_ = w.Store.Audit(0, "system", "account.renamed", "account", strconv.FormatInt(id, 10), map[string]any{"from": username, "to": newName, "warnings": result["warnings"]})
	j.finish("completed", strings.Join(notes, "; "))
}

// nameReserved reports whether another account holds this account's user name, as a former one or
// for a rename that waits: the Linux user of that name is the other account's.
func (w *Worker) nameReserved(id int64) error {
	var n int
	if err := w.Store.DB.QueryRow("SELECT COUNT(*) FROM account_former_names f JOIN accounts a ON a.username=f.username WHERE a.id=? AND f.account_id<>a.id", id).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return errors.New("the user name belongs to another account, which had it before or is being renamed to it")
	}
	return nil
}

// saveRename writes the new name and home to every row that holds them, or to none.
func (w *Worker) saveRename(id int64, username, newName, home, newHome, domain string) error {
	tx, err := w.Store.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	statements := []struct {
		query string
		args  []any
	}{
		{"UPDATE accounts SET username=?,home_dir=? WHERE id=?", []any{newName, newHome, id}},
		// The owner signs in to the panel with the account's name.
		{"UPDATE users u JOIN accounts a ON a.user_id=u.id SET u.username=? WHERE a.id=? AND u.username=?", []any{newName, id, username}},
		{"DELETE FROM account_former_names WHERE username=? AND account_id=?", []any{newName, id}},
		{"INSERT INTO account_former_names(username,account_id) VALUES (?,?)", []any{username, id}},
		{"UPDATE app_services SET command=REGEXP_REPLACE(command,?,?) WHERE account_id=?", []any{regexp.QuoteMeta(home) + "(?![A-Za-z0-9_.-])", newHome, id}},
		{"UPDATE mail_forwarders f JOIN mail_domains m ON m.id=f.domain_id SET f.destination=CONCAT('|',?,SUBSTRING(f.destination,?)) WHERE m.account_id=? AND LEFT(f.destination,?)=?",
			[]any{newHome + "/", len(home) + 3, id, len(home) + 2, "|" + home + "/"}},
		// Backups are kept by user name, like those of a terminated account; jobAccountRename makes a
		// new one. Those in the home moved with it.
		{"UPDATE backups SET username=?,domain=?,former_account_id=account_id,account_id=NULL WHERE account_id=? AND type<>'home' AND status='completed'", []any{username, domain, id}},
		{"UPDATE backups SET path=CONCAT(?,SUBSTRING(path,?)) WHERE account_id=? AND type='home' AND LEFT(path,?)=?", []any{newHome + "/", len(home) + 2, id, len(home) + 1, home + "/"}},
	}
	for _, column := range []string{"sites.document_root", "ftp_accounts.home_dir", "leech_protection.path", "leech_events.path", "leech_reenables.path"} {
		table, field, _ := strings.Cut(column, ".")
		statements = append(statements, struct {
			query string
			args  []any
		}{"UPDATE " + table + " SET " + field + "=CONCAT(?,SUBSTRING(" + field + ",?)) WHERE account_id=? AND (" + field + "=? OR LEFT(" + field + ",?)=?)",
			[]any{newHome, len(home) + 1, id, home, len(home) + 1, home + "/"}})
	}
	for _, s := range statements {
		if _, err := tx.Exec(s.query, s.args...); err != nil {
			return err
		}
	}
	return tx.Commit()
}
