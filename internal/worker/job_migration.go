// Jobs that bring an account in from another server or from an uploaded archive.

package worker

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"otonopanel/v3/internal/security"
)

// jobMigrationTransfer makes a backup on the old cPanel server and downloads it; the agent works in the background and this job polls it.
func (w *Worker) jobMigrationTransfer(j *job) {
	var host, account, endpoint string
	if err := w.Store.DB.QueryRow(`SELECT source_host,source_account,(SELECT endpoint FROM nodes WHERE is_local=1 ORDER BY id LIMIT 1) FROM migrations WHERE id=?`, j.payload.MigrationID).Scan(&host, &account, &endpoint); err != nil {
		j.fail(err.Error())
		return
	}
	var raw map[string]any
	_ = json.Unmarshal(j.raw, &raw)
	raw["action"] = "start"
	migrationID := j.payload.MigrationID
	fail := func(message string) {
		_, _ = w.Store.DB.Exec("UPDATE migrations SET status='failed',message=?,finished_at=UTC_TIMESTAMP(3) WHERE id=?", message, migrationID)
		j.fail(message)
	}
	// The remote backup and the download can take hours, longer than one agent call:
	// the agent runs it in the background and this loop asks for its state.
	w.background(j.finish, func() {
		// The login of a list of accounts is sealed (api createMigrationBatch).
		for _, key := range []string{"password", "token"} {
			sealed, _ := raw[key].(string)
			if j.payload.RestoreAs == 0 { // a single transfer: as the administrator typed it
				break
			}
			opened, err := security.OpenTOTP(migrationID, sealed)
			if err != nil {
				fail(err.Error())
				return
			}
			raw[key] = opened
		}
		if _, err := w.Agent.Call(endpoint, "migration.transfer", raw); err != nil {
			fail(err.Error())
			return
		}
		_, _ = w.Store.DB.Exec("UPDATE migrations SET status='running',progress=10,message='connecting' WHERE id=?", migrationID)
		deadline, shown := time.Now().Add(4*time.Hour), ""
		for time.Now().Before(deadline) {
			time.Sleep(15 * time.Second)
			state, err := w.Agent.Call(endpoint, "migration.transfer", map[string]any{"action": "status", "migrationId": migrationID})
			if err != nil {
				fail(err.Error())
				return
			}
			phase, _ := state["phase"].(string)
			if done, _ := state["done"].(bool); done {
				if message, _ := state["error"].(string); message != "" {
					fail(message)
					return
				}
				archive, _ := state["archivePath"].(string)
				message := "archive downloaded; restore it from Restore archive"
				if j.payload.RestoreAs > 0 && w.RestoreNew != nil { // one of a list: the account is made too
					var remote map[string]any
					if direct, _ := state["direct"].(bool); direct {
						remote = raw
					}
					restore, err := w.RestoreNew(j.payload.RestoreAs, archive, j.payload.PackageID, remote)
					if err != nil && remote != nil {
						fail(err.Error())
						return
					}
					if err != nil {
						_, _ = w.Store.DB.Exec("UPDATE migrations SET archive_path=? WHERE id=?", archive, migrationID)
						fail("downloaded, but not restored: " + err.Error() + ". Restore it from Restore archive")
						return
					}
					message = fmt.Sprintf("archive downloaded; the restore is migration %d", restore)
					if remote != nil {
						message = fmt.Sprintf("account created; its files and databases are copied by migration %d", restore)
					}
				}
				_, _ = w.Store.DB.Exec("UPDATE migrations SET status='completed',progress=100,message=?,archive_path=?,finished_at=UTC_TIMESTAMP(3) WHERE id=?", message, archive, migrationID)
				j.done()
				return
			}
			progress := 20
			if strings.HasPrefix(phase, "downloading") {
				progress = 50
				mb, _ := state["bytesDone"].(float64)
				if total, _ := state["bytesTotal"].(float64); total > 0 {
					progress += int(45 * min(mb/total, 1))
					phase += fmt.Sprintf(" (%.0f of %.0f MB)", mb/1024/1024, total/1024/1024)
				} else {
					phase += fmt.Sprintf(" (%.0f MB)", mb/1024/1024)
				}
			}
			// The Activity panel reads the job's log and progress; the log has room for 500 lines, so
			// a line is added per step and percent, not per MB.
			step, _, _ := strings.Cut(phase, ":")
			step, _, _ = strings.Cut(step, " (")
			if step = fmt.Sprint(progress, step); step != shown {
				shown = step
				j.log.agentLines([]string{time.Now().Format("15:04:05") + " " + phase}, progress)
			}
			_, _ = w.Store.DB.Exec("UPDATE migrations SET progress=?,message=? WHERE id=?", progress, phase, migrationID)
		}
		fail("the transfer did not finish within 4 hours")
	})
}

// jobMigrationRestore brings an archive (cPanel's or our own) into an account. A direct copy from
// the cPanel server can take hours, so it runs beside the queue.
func (w *Worker) jobMigrationRestore(j *job) {
	var raw struct {
		Password string
		Remote   map[string]any
	}
	_ = json.Unmarshal(j.raw, &raw)
	if raw.Remote == nil {
		w.migrationRestore(j, nil)
		return
	}
	w.background(j.finish, func() {
		password, err := security.OpenTOTP(j.payload.MigrationID, raw.Password)
		if err != nil {
			_, _ = w.Store.DB.Exec("UPDATE migrations SET status='failed',message=?,finished_at=UTC_TIMESTAMP(3) WHERE id=?", err.Error(), j.payload.MigrationID)
			j.fail(err.Error())
			return
		}
		raw.Remote["password"] = password
		// The agent's steps are the migration's message too: the Migration page shows that.
		toLog := w.Agent.Progress
		w.Agent.Progress = func(lines []string, percent int) {
			toLog(lines, percent)
			if len(lines) > 0 {
				_, step, _ := strings.Cut(lines[len(lines)-1], " ")
				_, _ = w.Store.DB.Exec("UPDATE migrations SET message=?,progress=GREATEST(progress,?) WHERE id=? AND status='running'", step, percent, j.payload.MigrationID)
			}
		}
		w.migrationRestore(j, raw.Remote)
	})
}

func (w *Worker) migrationRestore(j *job, remote map[string]any) {
	var archive, username, home, domain, endpoint, accountStatus string
	var accountID int64
	if err := w.Store.DB.QueryRow(`SELECT m.archive_path,a.username,a.home_dir,a.domain,n.endpoint,a.status,a.id FROM migrations m JOIN accounts a ON a.id=m.account_id JOIN nodes n ON n.id=a.node_id WHERE m.id=?`, j.payload.MigrationID).Scan(&archive, &username, &home, &domain, &endpoint, &accountStatus, &accountID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			_, _ = w.Store.DB.Exec("UPDATE migrations SET status='failed',message='target account no longer exists',finished_at=UTC_TIMESTAMP(3) WHERE id=? AND status IN ('queued','running')", j.payload.MigrationID)
		}
		j.fail(err.Error())
		return
	}
	if accountStatus != "active" {
		message := "target account is not active (" + accountStatus + "); provision it before restoring"
		_, _ = w.Store.DB.Exec("UPDATE migrations SET status='failed',message=?,finished_at=UTC_TIMESTAMP(3) WHERE id=?", message, j.payload.MigrationID)
		j.fail(message)
		return
	}
	_, _ = w.Store.DB.Exec("UPDATE migrations SET status='running',progress=25,message='extracting archive' WHERE id=?", j.payload.MigrationID)
	failMigration := func(message string) {
		_, _ = w.Store.DB.Exec("UPDATE migrations SET status='failed',message=?,finished_at=UTC_TIMESTAMP(3) WHERE id=?", message, j.payload.MigrationID)
		j.fail(message)
	}
	info, err := w.Agent.Call(endpoint, "migration.inspect", map[string]any{"archivePath": archive, "username": username})
	if err != nil {
		failMigration(err.Error())
		return
	}
	if exists, known := info["userExists"].(bool); known && !exists {
		// A rebuilt server: the panel database came back from its backup, the account's Linux
		// user, home and web server files did not. Set them up, then run this restore again.
		if j.payload.Rebuild {
			failMigration("the account's Linux user is still missing after it was set up again")
			return
		}
		_, _ = w.Store.DB.Exec("UPDATE migrations SET message='setting the account up on this server again' WHERE id=?", j.payload.MigrationID)
		if _, err := w.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('account.provision','queued',?)`, fmt.Sprintf(`{"accountId":%d,"rebuild":true,"migrationId":%d}`, accountID, j.payload.MigrationID)); err != nil {
			failMigration(err.Error())
			return
		}
		j.done()
		return
	}
	if own, _ := info["snapshot"].(bool); own {
		notes, err := w.restoreArchive(accountID, username, home, archive, endpoint, j.payload.Existing)
		if err != nil {
			failMigration(err.Error())
			return
		}
		notes = shortNotes(notes)
		message := "restore completed"
		if len(notes) > 0 {
			message += "; not restored: " + strings.Join(notes, "; ")
			if r := []rune(message); len(r) > 900 {
				message = string(r[:900]) + " (audit log)"
			}
		}
		_ = w.Store.Audit(0, "system", "account.restored", "migration", strconv.FormatInt(j.payload.MigrationID, 10), map[string]any{"account": username, "notRestored": notes})
		_, _ = w.Store.DB.Exec("UPDATE migrations SET status='completed',progress=100,message=?,finished_at=UTC_TIMESTAMP(3) WHERE id=?", message, j.payload.MigrationID)
		w.dropFetched(endpoint, archive)
		j.done()
		return
	}
	// A restore over an account replaces the databases it owns (agent migration.go).
	owned, _ := w.accountDatabases(accountID)
	request := map[string]any{"archivePath": archive, "username": username, "homeDir": home, "domain": domain, "domains": w.accountDomains(accountID), "ownedDatabases": owned, "quota": w.quotaLimits(accountID)}
	if remote != nil {
		request["remote"] = remote
	}
	result, err := w.Agent.Call(endpoint, "migration.restore", request)
	if err != nil {
		if remote != nil {
			err = fmt.Errorf("%w. Terminate the account here before you transfer it again", err)
		}
		_, _ = w.Store.DB.Exec("UPDATE migrations SET status='failed',message=?,finished_at=UTC_TIMESTAMP(3) WHERE id=?", err.Error(), j.payload.MigrationID)
		j.fail(err.Error())
		return
	}
	mapped := 0
	if raw, ok := result["databases"].([]any); ok {
		users := map[string]any{}
		if u, ok := result["databaseUsers"].(map[string]any); ok {
			users = u
		}
		for _, item := range raw {
			db := fmt.Sprint(item)
			dbUser := username
			if u, ok := users[db].(string); ok && u != "" {
				dbUser = u
			}
			res, err := w.Store.DB.Exec(`INSERT IGNORE INTO account_databases(account_id,engine,name,username,status,charset,remote_hosts) VALUES (?,'mariadb',?,?,'active','utf8mb4','[]')`, accountID, db, dbUser)
			if err == nil {
				if n, _ := res.RowsAffected(); n > 0 {
					mapped++
				}
			}
		}
	}
	message := "restore completed"
	if mapped > 0 {
		message = fmt.Sprintf("restore completed; %d databases mapped", mapped)
	}
	if moved := anyList(result["phpDirectivesMoved"]); len(moved) > 0 {
		names := make([]string, 0, 20)
		for _, item := range moved {
			if len(names) == 20 { // the names come from the archive: keep the message short
				names = append(names, fmt.Sprintf("and %d more", len(moved)-20))
				break
			}
			names = append(names, fmt.Sprint(item))
		}
		message += "; php_flag/php_value moved from .htaccess to .user.ini in: " + strings.Join(names, ", ")
	}
	if replaced := anyList(result["replacedDatabases"]); len(replaced) > 0 {
		message += fmt.Sprintf("; %d databases replaced", len(replaced))
	}
	if skipped, ok := result["skippedDatabases"].([]any); ok && len(skipped) > 0 {
		names := make([]string, 0, len(skipped))
		for _, item := range skipped {
			names = append(names, fmt.Sprint(item))
		}
		message += "; databases not imported (they exist here already unless it says why): " + strings.Join(names, ", ")
	}
	if note, _ := result["databaseNote"].(string); note != "" {
		message += "; " + note
	}
	if notImported := w.importCPanelParts(endpoint, accountID, domain, result); len(notImported) > 0 {
		message += "; not imported: " + strings.Join(notImported, "; ")
		_ = w.Store.Audit(0, "system", "migration.not_imported", "migration", strconv.FormatInt(j.payload.MigrationID, 10), map[string]any{"items": notImported})
	}
	if r := []rune(message); len(r) > 1000 { // the column's size: a longer one is refused, and the status with it
		message = string(r[:980]) + " (audit log)"
	}
	_, _ = w.Store.DB.Exec("UPDATE migrations SET status='completed',progress=100,message=?,finished_at=UTC_TIMESTAMP(3) WHERE id=?", message, j.payload.MigrationID)
	// Imported mail lands in /var/vmail; it moves into the account home like all mail.
	_, _ = w.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) SELECT 'mail.home.move','queued',JSON_OBJECT('mailboxId',b.id)
			FROM mailboxes b JOIN mail_domains m ON m.id=b.domain_id WHERE m.account_id=?`, accountID)
	j.done()
}
