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

	"otonopanel/v3/internal/agent"
	"otonopanel/v3/internal/security"
)

// transferIdle is longer than the agent's own limits for the silent parts of a transfer (3 hours for
// the backup on the cPanel server, migration_transfer.go), so its reason is the one shown.
const transferIdle = 4 * time.Hour

// activityNote ends a progress message with the time data last moved.
func activityNote(idle time.Duration) string {
	return ", last activity " + time.Now().Add(-idle).Format("15:04:05")
}

// jobMigrationTransfer makes a backup on the old cPanel server and downloads it; the agent works in the background and this job polls it.
func (w *Worker) jobMigrationTransfer(j *job) {
	// On the server the account goes to, so that nothing passes through the panel's.
	var endpoint string
	var node int64
	if err := w.Store.DB.QueryRow(`SELECT n.id,n.endpoint FROM migrations m JOIN nodes n ON n.id=COALESCE(m.node_id,(SELECT id FROM nodes WHERE is_local=1 ORDER BY id LIMIT 1)) WHERE m.id=?`, j.payload.MigrationID).Scan(&node, &endpoint); err != nil {
		_, _ = w.Store.DB.Exec("UPDATE migrations SET status='failed',message='its server is no longer in the panel',finished_at=UTC_TIMESTAMP(3) WHERE id=?", j.payload.MigrationID)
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
		// Without a change for transferIdle the transfer is given up, however long it ran before.
		started, changed, last, shown := time.Now(), time.Now(), "", ""
		unanswered, restarts := 0, 0
		for time.Since(changed) < transferIdle && time.Since(started) < agent.LongOpMax {
			time.Sleep(15 * time.Second)
			state, err := w.Agent.Call(endpoint, "migration.transfer", map[string]any{"action": "status", "migrationId": migrationID})
			if err != nil {
				// The transfer runs in the agent: one question lost on the way to another server
				// must not end hours of copying. An agent that was restarted has lost it: nothing was
				// made here yet, so it starts again.
				if strings.Contains(err.Error(), "no such transfer in the agent") && restarts < 2 {
					restarts++
					if _, err := w.Agent.Call(endpoint, "migration.transfer", raw); err == nil {
						j.log.step("the server's agent was restarted: the transfer starts again")
						changed, last, unanswered = time.Now(), "", 0
						continue
					}
				}
				if unanswered++; unanswered < 8 {
					continue
				}
				fail(err.Error())
				return
			}
			unanswered = 0
			phase, _ := state["phase"].(string)
			if now := fmt.Sprint(phase, state["bytesDone"]); now != last {
				last, changed = now, time.Now()
				jobActive(j.id, 0)
			}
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
					if err := j.writes(); err != nil {
						fail(err.Error())
						return
					}
					restore, err := w.RestoreNew(j.payload.RestoreAs, archive, node, j.payload.PackageID, node, remote)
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
			_, _ = w.Store.DB.Exec("UPDATE migrations SET progress=?,message=? WHERE id=?", progress, phase+activityNote(time.Since(changed)), migrationID)
		}
		fail("the transfer showed no progress for 4 hours, or ran for 7 days")
	})
}

// copyArchive copies an archive from one server to another through the panel, which is the only
// one that reaches both. The copy has a fetched archive's name: dropFetched removes it after the
// restore. An unfinished one is removed by the agent (migration.upload.chunk, migration.archives).
// show gets each new step, and its percentage of the copy.
func (w *Worker) copyArchive(from, to, archive, username string, show func(step string, percent int)) (string, error) {
	ext := ".tar.gz"
	if strings.HasSuffix(archive, ".tar") {
		ext = ".tar"
	}
	name := fetchedPrefix + "cpmove-" + username + "-" + time.Now().UTC().Format("20060102T150405Z") + ext
	var client agent.Client // not w.Agent: that asks for the job's log lines beside every call
	send := func(chunk map[string]any) (map[string]any, error) {
		chunk["name"] = name
		return client.Call(to, "migration.upload.chunk", chunk)
	}
	// A large archive is tens of thousands of calls to another server: one that fails is asked
	// again. The agent takes a chunk it has already as written, so a lost answer does no harm.
	// The first error is reported with the last: after "no disk space" the agent has dropped the
	// partial file, and the tries after it only say that it is gone.
	patient := func(call func() (map[string]any, error)) (map[string]any, error) {
		var first, last error
		for try := 0; try < 4; try++ {
			if try > 0 {
				time.Sleep(time.Duration(try) * 5 * time.Second)
			}
			result, err := call()
			if err == nil {
				return result, nil
			}
			if first == nil {
				first = err
			} else if err.Error() != first.Error() {
				last = err
			}
		}
		if last != nil {
			return nil, fmt.Errorf("%w (then: %v)", first, last)
		}
		return nil, first
	}
	size, shown := int64(-1), -1
	for offset := int64(0); offset != size; {
		part, err := patient(func() (map[string]any, error) {
			return client.Call(from, "backup.read", map[string]any{"path": archive, "offset": offset, "limit": 512 << 10}) // older agents take 1 MiB a request, in base64
		})
		read, _ := part["read"].(float64)
		total, _ := part["size"].(float64)
		if err == nil && (read <= 0 || size >= 0 && int64(total) != size) {
			err = errors.New("the archive changed while it was copied")
		}
		if err == nil {
			_, err = patient(func() (map[string]any, error) { return send(map[string]any{"data": part["data"], "offset": offset}) })
		}
		if err != nil {
			_, _ = send(map[string]any{"abort": true})
			return "", fmt.Errorf("copy the archive to the account's server: %w", err)
		}
		offset, size = offset+int64(read), int64(total)
		if percent := int(offset * 100 / size); percent != shown {
			shown = percent
			show(fmt.Sprintf("copying the archive to the account's server: %d of %d MB", offset>>20, size>>20), percent)
		}
	}
	done, err := send(map[string]any{"done": true})
	if err != nil {
		return "", fmt.Errorf("copy the archive to the account's server: %w", err)
	}
	path, _ := done["archivePath"].(string)
	if path == "" {
		return "", errors.New("the account's server did not say where it put the archive")
	}
	return path, nil
}

// showSteps makes the agent's steps the migration's message too, as the Migration page shows that:
// the step or the copy that runs with its bytes, and when data last moved. w is the job's own.
func (w *Worker) showSteps(j *job) {
	toLog, toJob := w.Agent.Progress, w.Agent.Active
	step, written := "", time.Time{}
	w.Agent.Progress = func(lines []string, percent int) {
		toLog(lines, percent)
		if len(lines) > 0 {
			_, step, _ = strings.Cut(lines[len(lines)-1], " ")
			_, _ = w.Store.DB.Exec("UPDATE migrations SET message=?,progress=GREATEST(progress,?) WHERE id=? AND status='running'", step, percent, j.payload.MigrationID)
		}
	}
	w.Agent.Active = func(status string, idle time.Duration) {
		toJob(status, idle)
		if status == "" {
			status = step
		}
		if status == "" || time.Since(written) < 10*time.Second {
			return
		}
		written = time.Now()
		_, _ = w.Store.DB.Exec("UPDATE migrations SET message=? WHERE id=? AND status='running'", status+activityNote(idle), j.payload.MigrationID)
	}
}

// jobMigrationRestore brings an archive (cPanel's or our own) into an account. It can take
// hours, so it runs beside the queue.
func (w *Worker) jobMigrationRestore(j *job) {
	var raw struct {
		Password string
		Remote   map[string]any
	}
	_ = json.Unmarshal(j.raw, &raw)
	if raw.Remote == nil {
		w.background(j.finish, func() { w.migrationRestore(j, nil) })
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
		w.migrationRestore(j, raw.Remote)
	})
}

func (w *Worker) migrationRestore(j *job, remote map[string]any) {
	w.showSteps(j)
	var archive, username, home, domain, endpoint, archiveEndpoint, accountStatus string
	var accountID, nodeID, archiveNode int64
	if err := w.Store.DB.QueryRow(`SELECT m.archive_path,a.username,a.home_dir,a.domain,n.endpoint,a.status,a.id,n.id,COALESCE(f.id,0),COALESCE(f.endpoint,'')
		FROM migrations m JOIN accounts a ON a.id=m.account_id JOIN nodes n ON n.id=a.node_id
		LEFT JOIN nodes f ON f.id=COALESCE(m.node_id,(SELECT id FROM nodes WHERE is_local=1 ORDER BY id LIMIT 1))
		WHERE m.id=?`, j.payload.MigrationID).Scan(&archive, &username, &home, &domain, &endpoint, &accountStatus, &accountID, &nodeID, &archiveNode, &archiveEndpoint); err != nil {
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
	// An older restore that waits for "in pieces" would put its archive over this one.
	_, _ = w.Store.DB.Exec("UPDATE migrations SET status='failed',message='replaced by a later restore' WHERE account_id=? AND id<>? AND status='tight'", accountID, j.payload.MigrationID)
	failMigration := func(message string) {
		_, _ = w.Store.DB.Exec("UPDATE migrations SET status='failed',message=?,finished_at=UTC_TIMESTAMP(3) WHERE id=?", message, j.payload.MigrationID)
		j.fail(message)
	}
	if archiveNode == 0 {
		failMigration("the server that holds the archive is no longer in the panel")
		return
	}
	if archiveNode != nodeID {
		if strings.HasSuffix(archive, ".settings.tar.gz") { // the agent knows it by this name only
			failMigration("this archive holds only the settings of a direct copy: transfer the account again")
			return
		}
		copied, err := w.copyArchive(archiveEndpoint, endpoint, archive, username, func(step string, percent int) {
			jobActive(j.id, 0)
			if percent%5 == 0 { // the job's log has room for 500 lines
				j.log.agentLines([]string{time.Now().Format("15:04:05") + " " + step}, percent/5)
			}
			_, _ = w.Store.DB.Exec("UPDATE migrations SET status='running',progress=?,message=? WHERE id=?", percent/5, step+activityNote(0), j.payload.MigrationID)
		})
		if err != nil {
			failMigration(err.Error())
			return
		}
		// Noted at once: a rebuild runs this job again, and the copy is there then.
		if _, err := w.Store.DB.Exec("UPDATE migrations SET archive_path=?,node_id=? WHERE id=?", copied, nodeID, j.payload.MigrationID); err != nil {
			w.dropFetched(endpoint, copied)
			failMigration(err.Error())
			return
		}
		w.dropFetched(archiveEndpoint, archive) // one an administrator put there stays
		archive = copied
	}
	_, _ = w.Store.DB.Exec("UPDATE migrations SET status='running',progress=25,message='extracting archive' WHERE id=?", j.payload.MigrationID)
	info, err := w.Agent.Call(endpoint, "migration.inspect", map[string]any{"archivePath": archive, "username": username})
	if err != nil {
		failMigration(err.Error())
		return
	}
	if err := j.writes(); err != nil {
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
	if j.payload.Pieces {
		request["inPieces"] = true
	}
	if j.payload.Exact {
		request["exactCheck"] = true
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
	if tight, _ := result["tight"].(string); tight != "" {
		// The administrator decides on the Migration page (API continueRestore); nothing is restored yet.
		_, _ = w.Store.DB.Exec("UPDATE migrations SET status='tight',progress=0,message=?,finished_at=UTC_TIMESTAMP(3) WHERE id=?", tight, j.payload.MigrationID)
		j.fail(tight + " (Transfers & migration)")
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
	if box, _ := result["accountMailbox"].(string); box != "" {
		message += "; the cPanel account's own mail goes to " + box + " (a mailbox that was here keeps its password)"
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
	w.dropFetched(endpoint, archive)
	// Imported mail lands in /var/vmail; it moves into the account home like all mail.
	_, _ = w.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) SELECT 'mail.home.move','queued',JSON_OBJECT('mailboxId',b.id)
			FROM mailboxes b JOIN mail_domains m ON m.id=b.domain_id WHERE m.account_id=?`, accountID)
	j.done()
}
