// Moving an account from one server of the panel to another (docs/REMOTE_NODES.md): the account is
// suspended, backed up, copied, set up on the other server and restored there. Until the panel's
// records point to the other server nothing is lost by a failure, and after it undoTransfer turns
// everything back. The old copy stays, suspended, until the administrator deletes it.

package worker

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"otonopanel/v3/internal/webpages"
)

type transfer struct {
	id, accountID, fromNode, toNode int64
	username, home, domain          string // the first two as they were when the move started
	fromIP, toIP, engine, status    string
	from, to, fromName              string // the agents, and the old server's name
	moveDNS                         bool
	upload                          int64 // the backup to restore from, when the old server is gone (lost)
	undo                            transferUndo
	cleanup                         transferCleanup
}

// lost: the old server is gone for good (api/node_replace.go). The account comes from its last
// uploaded backup, and nothing is asked of the old server.
func (t *transfer) lost() bool { return t.upload != 0 }

// transferUndo is what a failed move puts back.
type transferUndo struct {
	Status   string           `json:"status,omitempty"` // lost: the account's state before, when not active
	Closed   bool             `json:"closed,omitempty"` // lost: the old server came back and its copy was closed
	Switched bool             `json:"switched"`         // the panel's records point to the new server
	Target   bool             `json:"target"`           // the new server may have a part of the account
	Engines  map[int64]string `json:"engines"`
	Records  []transferRecord `json:"records"`
	Zones    map[int64]int64  `json:"zones"` // moved with the account, and the server each was on
	Backups  []int64          `json:"backups"`
	Copies   []string         `json:"copies"` // the move's own backup on the old server
}

type transferRecord struct {
	ID   int64  `json:"id"`
	Zone int64  `json:"zone"`
	Old  string `json:"old"`
	New  string `json:"new"`
}

// transferCleanup is what the old copy consists of.
type transferCleanup struct {
	Terminate map[string]any   `json:"terminate"`
	Services  []accountService `json:"services"`
}

func (w *Worker) loadTransfer(id int64) (*transfer, error) {
	t := &transfer{}
	var undo, cleanup []byte
	err := w.Store.DB.QueryRow(`SELECT t.id,t.account_id,t.from_node,t.to_node,t.username,t.home_dir,a.domain,t.from_ip,t.to_ip,t.engine,t.status,t.move_dns,COALESCE(t.upload_id,0),
		f.endpoint,n.endpoint,f.name,COALESCE(t.undo_state,'{}'),COALESCE(t.cleanup,'{}')
		FROM account_transfers t JOIN accounts a ON a.id=t.account_id JOIN nodes f ON f.id=t.from_node JOIN nodes n ON n.id=t.to_node WHERE t.id=?`, id).Scan(
		&t.id, &t.accountID, &t.fromNode, &t.toNode, &t.username, &t.home, &t.domain, &t.fromIP, &t.toIP, &t.engine, &t.status, &t.moveDNS, &t.upload,
		&t.from, &t.to, &t.fromName, &undo, &cleanup)
	if err == nil {
		err = errors.Join(json.Unmarshal(undo, &t.undo), json.Unmarshal(cleanup, &t.cleanup))
	}
	return t, err
}

func (w *Worker) jobAccountTransfer(j *job) {
	t, err := w.loadTransfer(j.payload.TransferID)
	if err != nil {
		j.fail(err.Error())
		return
	}
	if t.status != "running" {
		j.fail("this move is " + t.status)
		return
	}
	notes, err := w.transferAccount(j, t)
	if err != nil {
		j.log.step("putting the panel's records back")
		message := err.Error()
		if left := w.undoTransfer(t, message); left != "" {
			message += ". " + left
		}
		j.fail(message)
		return
	}
	notes = shortNotes(notes)
	_ = w.Store.Audit(0, "system", "account.transferred", "account", strconv.FormatInt(t.accountID, 10), map[string]any{"from": t.fromNode, "to": t.toNode, "notMoved": notes})
	j.finish("completed", strings.Join(notes, "; "))
}

// lostAnswers is the error of a move from a lost server that answers after all: its files are newer
// than the backup, so nothing more is done and its copy stays as it is.
func (w *Worker) lostAnswers(t *transfer) error {
	if !t.lost() {
		return nil
	}
	if _, err := w.Agent.Call(t.from, "node.ping", map[string]any{}); err == nil {
		return fmt.Errorf("the server %s answers again: nothing was restored over its accounts. Take it back into use under Servers, or move the account from it", t.fromName)
	}
	return nil
}

// transferAccount does the move; notes name what the owner or the administrator has to look at.
func (w *Worker) transferAccount(j *job, t *transfer) (notes []string, err error) {
	if err := w.lostAnswers(t); err != nil {
		return nil, err
	}
	// What the old copy is made of, now: afterwards the records belong to the new server.
	t.cleanup.Terminate = map[string]any{"username": t.username, "homeDir": t.home, "domain": t.domain}
	if err := w.addTerminateScope(t.cleanup.Terminate, t.accountID, t.domain, !t.moveDNS, false); err != nil {
		return nil, err
	}
	services, errs := w.accountServices(t.accountID)
	if len(errs) > 0 {
		return nil, errors.New(strings.Join(errs, "; "))
	}
	t.cleanup.Services = services
	raw, err := json.Marshal(t.cleanup)
	if err != nil {
		return nil, err
	}
	if _, err := w.Store.DB.Exec("UPDATE account_transfers SET cleanup=? WHERE id=?", raw, t.id); err != nil {
		return nil, err
	}
	mailDomains, err := w.column("SELECT domain FROM mail_domains WHERE account_id=?", t.accountID)
	if err != nil {
		return nil, err
	}
	// Before the account closes, and before anything can go wrong: the way back deletes the names below
	// from the new server, so none of them may be somebody else's there.
	if err := w.removeLeftovers(t.accountID, t.toNode); err != nil {
		return nil, err
	}
	databases, databaseUsers, err := w.databasesWithUsers(t.accountID)
	if err != nil {
		return nil, err
	}
	if _, err := w.Agent.Call(t.to, "account.transfer.check", map[string]any{"username": t.username, "homeDir": t.home, "databases": databases, "databaseUsers": databaseUsers}); err != nil {
		return nil, err
	}

	var copied string
	if t.lost() {
		copied, err = w.fetchLost(j, t)
	} else {
		copied, notes, err = w.copyFromOld(j, t, mailDomains)
	}
	if err != nil {
		return nil, err
	}
	defer w.dropFetched(t.to, copied)

	// Fetching the backup took minutes: asked again before the records move.
	if err := w.lostAnswers(t); err != nil {
		return nil, err
	}
	if err := w.switchTransfer(t); err != nil {
		return nil, err
	}
	j.log.step("setting the account up on the new server")
	p, err := w.provisionPayload(t.accountID)
	if err == nil {
		err = p.recordsErr
	}
	if err != nil {
		return nil, err
	}
	// The zones are published by the jobs that the restore queues, after those of the mailboxes: mail
	// for an address that the new server does not know yet would be refused for good.
	delete(p.agent, "dns")
	limits := w.quotaLimits(t.accountID) // the account's own disk limit wins over the package's
	p.agent["diskMb"], p.agent["inodes"] = limits["diskMb"], limits["inodes"]
	if _, err := w.Agent.Call(t.to, "account.provision", p.agent); err != nil {
		return nil, fmt.Errorf("setting the account up: %w", err)
	}
	// And before the backup is put in place; a failure here turns the records back (undoTransfer).
	// shortcut: a server that comes back during the restore itself is seen only afterwards (closeReturned), a check per restore step when that matters.
	if err := w.lostAnswers(t); err != nil {
		return nil, err
	}
	more, err := w.restoreArchive(t.accountID, t.username, t.home, copied, t.to, true)
	if err != nil {
		return nil, fmt.Errorf("restore: %w", err)
	}
	for _, note := range more {
		if strings.HasPrefix(note, "database ") && strings.HasSuffix(note, "(exists already)") {
			return nil, errors.New("restore: " + note) // its data would stay behind, and go with the old copy
		}
	}
	notes = append(append(notes, more...), w.transferRest(t, mailDomains)...)

	message := strings.Join(shortNotes(notes), "; ")
	tx, err := w.Store.DB.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	res, err := tx.Exec("UPDATE account_transfers SET status='moved',message=?,finished_at=UTC_TIMESTAMP(3) WHERE id=? AND status='running'", message, t.id)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, errors.New("the move took too long and was turned back") // reapStuck and releaseTransfers
	}
	if _, err := tx.Exec("UPDATE accounts SET status='active',updated_at=UTC_TIMESTAMP(3) WHERE id=? AND status='transferring'", t.accountID); err != nil {
		return nil, err
	}
	if t.lost() {
		// An older copy on a third server sends its mail to where the account is now.
		if _, err := tx.Exec("UPDATE account_transfers SET to_node=? WHERE account_id=? AND to_node=? AND status='moved' AND id<>?", t.toNode, t.accountID, t.fromNode, t.id); err != nil {
			return nil, err
		}
		if t.undo.Status == "suspended" {
			if _, err := tx.Exec("INSERT INTO jobs(type,status,payload) VALUES ('account.suspend','queued',JSON_OBJECT('accountId',?,'previousStatus','active','quiet',TRUE))", t.accountID); err != nil {
				return nil, err
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	w.queueSenderIPs(false)
	return notes, nil // the mail kept meanwhile follows with the next forwardHeldMail
}

// copyFromOld closes the account on its old server and copies it, as an archive, to the new one.
func (w *Worker) copyFromOld(j *job, t *transfer, mailDomains []any) (copied string, notes []string, err error) {
	j.log.step("closing the account on %s", t.fromName)
	people, _ := w.accountPeople(t.accountID)
	if _, err := w.Agent.Call(t.from, "account.suspend", map[string]any{"username": t.username, "homeDir": t.home, "domain": t.domain, "mailDomains": mailDomains}); err != nil {
		return "", nil, err
	}
	// Nothing may write to the databases once they are copied.
	if err := w.databaseLocks(t.from, t.accountID, "lock"); err != nil {
		return "", nil, fmt.Errorf("database users: %w", err)
	}
	if note := w.endPMA(people); note != "" {
		notes = append(notes, note)
	}
	w.showMovingPage(t)

	request, err := w.backupRequest(t.accountID, t.from, t.username, t.home)
	if err != nil {
		return "", nil, err
	}
	previous := ""
	_ = w.Store.DB.QueryRow(previousSnapshotSQL, t.accountID).Scan(&previous)
	request["incremental"], request["previousPath"], request["compressed"], request["ioPriority"] = previous != "", previous, true, w.Store.TweakString("system.background_io")
	request["ownBackups"] = true // ~/backups/backup-*: deleted with the old copy
	// Compressed: the archive goes over the network twice, to the panel and from it.
	saved, err := w.Agent.Call(t.from, "backup.create", request)
	if err != nil {
		return "", nil, fmt.Errorf("copy of the account: %w", err)
	}
	snapshot, _ := saved["path"].(string)
	archive, _ := saved["archivePath"].(string)
	// For a move cut off by a panel restart, where nothing deferred runs.
	t.undo.Copies = []string{snapshot, archive}
	if raw, err := json.Marshal(t.undo); err == nil {
		_, _ = w.Store.DB.Exec("UPDATE account_transfers SET undo_state=? WHERE id=?", raw, t.id)
	}
	defer func() {
		if _, err := w.Agent.Call(t.from, "backup.prune", map[string]any{"paths": []any{snapshot, archive}}); err != nil {
			log.Printf("transfer %d: the copy on the old server stays: %v", t.id, err)
		}
	}()
	if archive == "" {
		return "", nil, errors.New("the old server made no archive of the account")
	}
	if warning, _ := saved["warning"].(string); warning != "" {
		// The old copy is deleted later, and with it the only copy of these files.
		return "", nil, errors.New("not everything can be moved; delete these files or give them to the account, or try again when they only vanished meanwhile: " + warning)
	}
	copied, err = w.copyArchive(t.from, t.to, archive, t.username, func(step string, percent int) {
		jobActive(j.id, 0)
		if percent%5 == 0 {
			j.log.agentLines([]string{time.Now().Format("15:04:05") + " " + step}, percent)
		}
	})
	return copied, notes, err
}

// fetchLost gets the account's last uploaded backup to the new server.
func (w *Worker) fetchLost(j *job, t *transfer) (string, error) {
	var remote, typ string
	var destination int64
	var config, secret []byte
	if err := w.Store.DB.QueryRow("SELECT u.remote_path,d.id,d.type,d.config,d.secret FROM backup_uploads u JOIN backup_destinations d ON d.id=u.destination_id WHERE u.id=? AND u.status='completed'", t.upload).
		Scan(&remote, &destination, &typ, &config, &secret); err != nil {
		return "", fmt.Errorf("the uploaded backup is no longer in the panel's list: %w", err)
	}
	call, err := w.fetchCall(typ, config, secret, path.Base(remote), destination)
	if err != nil {
		return "", err
	}
	j.log.step("fetching the last backup, %s", call["name"])
	result, err := w.Agent.Call(t.to, "backup.destination", call)
	if err != nil {
		w.dropFetched(t.to, fetchedPrefix+strings.TrimSuffix(path.Base(remote), ".enc")) // only its answer may be lost
		return "", fmt.Errorf("fetch the backup: %w", err)
	}
	copied, _ := result["path"].(string)
	if copied == "" {
		return "", errors.New("the backup did not arrive")
	}
	return copied, nil
}

// switchTransfer points the panel's records at the new server, all together.
func (w *Worker) switchTransfer(t *transfer) error {
	names, err := nameserverNames(w.Store.DB)
	if err != nil {
		return err
	}
	tx, err := w.Store.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	u := transferUndo{Switched: true, Target: true, Engines: map[int64]string{}, Zones: map[int64]int64{}, Records: []transferRecord{}, Copies: t.undo.Copies, Status: t.undo.Status}
	rows, err := tx.Query("SELECT id,engine FROM sites WHERE account_id=? FOR UPDATE", t.accountID)
	if err != nil {
		return err
	}
	for rows.Next() {
		var id int64
		var engine string
		if err := rows.Scan(&id, &engine); err != nil {
			rows.Close()
			return err
		}
		u.Engines[id] = engine
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	// A zone may be on a third server, where an earlier move left it.
	for zones, query := range map[bool]string{
		true:  "SELECT id,node_id FROM dns_zones WHERE account_id=? AND ?=1 AND node_id<>?",
		false: "SELECT id,0 FROM backups WHERE account_id=? AND ?>=0 AND type='home' AND COALESCE(node_id,0)<>?",
	} {
		rows, err := tx.Query(query, t.accountID, t.moveDNS, t.toNode)
		if err != nil {
			return err
		}
		for rows.Next() {
			var id, node int64
			if err := rows.Scan(&id, &node); err != nil {
				rows.Close()
				return err
			}
			if zones {
				u.Zones[id] = node
			} else if !t.lost() { // those in the home are gone with the old server
				u.Backups = append(u.Backups, id)
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
	}
	// Addresses before TXT, as in LoadIPMovePlan.
	records, err := tx.Query(`SELECT r.id,r.zone_id,z.domain,r.name,r.type,r.content FROM dns_records r JOIN dns_zones z ON z.id=r.zone_id
		WHERE z.account_id=? AND (r.type IN ('A','AAAA') OR r.type='TXT' AND r.content LIKE '%v=spf1%') ORDER BY r.type,r.id FOR UPDATE`, t.accountID)
	if err != nil {
		return err
	}
	pair := ipPairMap([]IPPair{{From: t.fromIP, To: t.toIP}})
	for records.Next() {
		var r transferRecord
		var zone, name, typ string
		if err := records.Scan(&r.ID, &r.Zone, &zone, &name, &typ, &r.Old); err != nil {
			records.Close()
			return err
		}
		if typ == "TXT" {
			r.New, _ = moveSPF(r.Old, pair, nil, false)
		} else {
			full := strings.ToLower(name) + "." + zone
			if name == "@" {
				full = zone
			}
			if names[full] && !t.moveDNS {
				continue // a name server of the zone, which stays
			}
			if to, ok := pair.move(r.Old); ok { // any other address is another server's
				r.New = to
			}
		}
		if r.New != "" && r.New != r.Old {
			u.Records = append(u.Records, r)
		}
	}
	records.Close()
	if err := records.Err(); err != nil {
		return err
	}
	exec := func(query string, args ...any) {
		if err == nil {
			_, err = tx.Exec(query, args...)
		}
	}
	exec("UPDATE accounts SET node_id=?,ip_address=? WHERE id=?", t.toNode, t.toIP, t.accountID)
	stack := w.nodeStack(t.toNode)
	for id, had := range u.Engines {
		exec("UPDATE sites SET node_id=?,engine=? WHERE id=?", t.toNode, engineOn(stack, had, t.engine), id)
	}
	exec("UPDATE backups SET node_id=? WHERE account_id=? AND node_id IS NULL AND (type<>'home' OR ?)", t.fromNode, t.accountID, t.lost())
	for _, id := range u.Backups { // in the home, so they move with it
		exec("UPDATE backups SET node_id=? WHERE id=?", t.toNode, id)
	}
	for id := range u.Zones {
		exec("UPDATE dns_zones SET node_id=? WHERE id=?", t.toNode, id)
	}
	for _, r := range u.Records {
		exec("UPDATE dns_records SET content=? WHERE id=?", r.New, r.ID)
	}
	exec("UPDATE dns_zones SET serial=serial+1 WHERE account_id=?", t.accountID)
	raw, jsonErr := json.Marshal(u)
	if jsonErr != nil {
		return jsonErr
	}
	exec("UPDATE account_transfers SET undo_state=? WHERE id=?", raw, t.id)
	if err == nil {
		err = tx.Commit()
	}
	if err == nil {
		t.undo = u
	}
	return err
}

// transferRest brings what a restore into an existing account leaves out (reapplyAccount): Web Disk
// logins, mailing lists, apps, Redis and the DKIM keys.
func (w *Worker) transferRest(t *transfer, mailDomains []any) (notes []string) {
	for kind, query := range map[string]string{
		"webdisk.sync": "JSON_OBJECT('accountId',account_id) FROM webdisk_accounts WHERE account_id=? GROUP BY account_id",
		"mail.list":    "JSON_OBJECT('listId',id) FROM mailing_lists WHERE account_id=?",
		"app.deploy":   "JSON_OBJECT('appId',id) FROM app_services WHERE account_id=? AND runtime IN ('node','python','ruby') AND status<>'stopped'",
	} {
		if _, err := w.Store.DB.Exec("INSERT INTO jobs(type,status,payload) SELECT '"+kind+"','queued',"+query, t.accountID); err != nil {
			notes = append(notes, kind+" ("+err.Error()+")")
		}
	}
	if t.lost() {
		return notes // the mail domains get new DKIM keys, and their records, from the restore
	}
	for _, domain := range mailDomains {
		key, err := w.Agent.Call(t.from, "mail.dkim.export", map[string]any{"domain": domain})
		if text, _ := key["key"].(string); err == nil && text != "" {
			_, err = w.Agent.Call(t.to, "mail.dkim.import", map[string]any{"domain": domain, "key": text})
		}
		if err != nil {
			notes = append(notes, fmt.Sprintf("DKIM key of %v (%v): make a new one under Email deliverability", domain, err))
		}
	}
	state, err := w.Agent.Call(t.from, "redis.account", map[string]any{"action": "status", "username": t.username})
	// The suspend disabled it: its memory limit says that the account has one.
	if memory, _ := state["configured"].(bool); err == nil && memory {
		if _, err := w.Agent.Call(t.to, "redis.account", map[string]any{"action": "enable", "username": t.username, "memoryMb": w.Store.TweakInt("redis.memory_mb")}); err != nil {
			notes = append(notes, "Redis ("+err.Error()+")")
		}
	}
	return notes
}

// movingPage is what a visitor sees who still reaches the old server.
const movingPage = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Moving</title></head>
<body style="font-family:sans-serif;max-width:36em;margin:15vh auto;padding:0 1em"><h1>This site is moving to another server</h1>
<p>Please try again in a few minutes. It can take a few hours until every network knows the new address.</p></body></html>`

func (w *Worker) showMovingPage(t *transfer) {
	sites := []map[string]any{}
	for _, domain := range anyStrings(t.cleanup.Terminate["domains"]) {
		sites = append(sites, map[string]any{"domain": domain, "account": t.username, "page": "moving"})
	}
	if _, err := w.Agent.Call(t.from, "web.pages", map[string]any{"mode": "all", "pages": map[string]any{"moving": webpages.Page{Content: movingPage}}, "sites": sites}); err != nil {
		log.Printf("transfer %d: page on the old server: %v", t.id, err)
	}
}

// anyStrings reads a list of names that may have been through JSON.
func anyStrings(v any) []string {
	if list, ok := v.([]string); ok {
		return list
	}
	out := []string{}
	for _, item := range anyList(v) {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// undoTransfer turns a move back: the records, the part of the account on the new server, and the
// account on the old one. It may run twice. It returns what could not be done.
func (w *Worker) undoTransfer(t *transfer, reason string) string {
	left := []string{}
	_, _ = w.Store.DB.Exec("UPDATE account_transfers SET status='undoing',message=? WHERE id=?", reason, t.id)
	if t.undo.Switched {
		if err := w.switchBack(t); err != nil {
			// The next try is releaseTransfers'.
			return "The panel's records could not be put back yet: " + err.Error()
		}
	}
	if t.undo.Target {
		if errs := w.removeCopy(t, t.to); len(errs) > 0 {
			left = append(left, "A part of the account is still on the new server; the next move there removes it first: "+strings.Join(errs, "; "))
		} else {
			t.undo.Target = false
		}
	}
	if len(t.undo.Copies) > 0 {
		if _, err := w.Agent.Call(t.from, "backup.prune", map[string]any{"paths": t.undo.Copies}); err != nil {
			log.Printf("transfer %d: the copy on the old server stays: %v", t.id, err)
		} else {
			t.undo.Copies = nil
		}
	}
	if t.lost() {
		status := "active"
		if t.undo.Status != "" {
			status = t.undo.Status
		}
		message := strings.Join(append([]string{reason}, left...), ". ")
		if err := w.endUndo(t, status, message); err != nil {
			return "The panel's records could not be put back yet: " + err.Error()
		}
		if status == "suspended" {
			_, _ = w.Store.DB.Exec("UPDATE sites SET status='suspended' WHERE account_id=?", t.accountID)
		}
		return strings.Join(left, ". ")
	}
	status := "active"
	_, err := w.Agent.Call(t.from, "account.unsuspend", map[string]any{"username": t.username, "homeDir": t.home, "domain": t.domain})
	if err == nil {
		err = w.databaseLocks(t.from, t.accountID, "unlock")
	}
	if err != nil {
		status = "suspended" // the Unsuspend button does the same again
		left = append(left, "The account is suspended on the old server, unsuspend it: "+err.Error())
	}
	message := strings.Join(append([]string{reason}, left...), ". ")
	if err := w.endUndo(t, status, message); err != nil {
		// Still "undoing": releaseTransfers tries again.
		return "The panel's records could not be put back yet: " + err.Error()
	}
	if status == "suspended" {
		_, _ = w.Store.DB.Exec("UPDATE sites SET status='suspended' WHERE account_id=?", t.accountID)
	} else {
		// Their configs still show the moving page.
		_, _ = w.Store.DB.Exec("INSERT INTO jobs(type,status,payload) SELECT 'site.apply','queued',JSON_OBJECT('siteId',id) FROM sites WHERE account_id=? AND status='active'", t.accountID)
	}
	return strings.Join(left, ". ")
}

// endUndo opens the account's record again and closes the move's, both or neither: nothing else ends
// the state "transferring".
func (w *Worker) endUndo(t *transfer, status, message string) error {
	raw, err := json.Marshal(t.undo)
	if err != nil {
		return err
	}
	tx, err := w.Store.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec("UPDATE accounts SET status=?,updated_at=UTC_TIMESTAMP(3) WHERE id=? AND status='transferring'", status, t.accountID); err != nil {
		return err
	}
	if _, err := tx.Exec("UPDATE account_transfers SET status='failed',message=?,undo_state=?,finished_at=UTC_TIMESTAMP(3) WHERE id=?", message, raw, t.id); err != nil {
		return err
	}
	return tx.Commit()
}

// removeLeftovers deletes what moves of this account that failed left on the server they went to; node 0
// means every server.
func (w *Worker) removeLeftovers(accountID, node int64) error {
	ids, err := w.column("SELECT id FROM account_transfers WHERE account_id=? AND ? IN (0,to_node) AND status='failed' ORDER BY id", accountID, node)
	if err != nil {
		return err
	}
	for _, raw := range ids {
		id, err := strconv.ParseInt(fmt.Sprint(raw), 10, 64)
		if err != nil {
			return err
		}
		old, err := w.loadTransfer(id)
		if err != nil {
			return err
		}
		if !old.undo.Target {
			continue
		}
		var server string
		var others int
		if err := w.Store.DB.QueryRow("SELECT n.name,(SELECT COUNT(*) FROM accounts b WHERE b.id<>? AND b.node_id=n.id AND (b.username=? OR b.home_dir=?)) FROM nodes n WHERE n.id=?",
			accountID, old.username, old.home, old.toNode).Scan(&server, &others); err != nil {
			return err
		}
		if node == 0 && others > 0 {
			// The name is another account's there by now: what is left cannot be told apart, and must not
			// keep this account from being terminated.
			log.Printf("transfer %d: what it left on %s stays: another account has the name %s there", id, server, old.username)
		} else if errs := w.removeCopy(old, old.to); len(errs) > 0 {
			return fmt.Errorf("an earlier move left a part of the account on %s, and it cannot be removed: %s", server, strings.Join(errs, "; "))
		}
		if _, err := w.Store.DB.Exec("UPDATE account_transfers SET undo_state=JSON_SET(undo_state,'$.target',FALSE) WHERE id=?", id); err != nil {
			return err
		}
	}
	return nil
}

// switchBack points the records at the old server again.
func (w *Worker) switchBack(t *transfer) error {
	tx, err := w.Store.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	exec := func(query string, args ...any) {
		if err == nil {
			_, err = tx.Exec(query, args...)
		}
	}
	exec("UPDATE accounts SET node_id=?,ip_address=? WHERE id=?", t.fromNode, t.fromIP, t.accountID)
	for id, engine := range t.undo.Engines {
		exec("UPDATE sites SET node_id=?,engine=? WHERE id=?", t.fromNode, engine, id)
	}
	for _, id := range t.undo.Backups {
		exec("UPDATE backups SET node_id=? WHERE id=?", t.fromNode, id)
	}
	for id, node := range t.undo.Zones {
		exec("UPDATE dns_zones SET node_id=? WHERE id=?", node, id)
	}
	for _, r := range t.undo.Records {
		exec("UPDATE dns_records SET content=? WHERE id=? AND content=?", r.Old, r.ID, r.New)
	}
	exec("UPDATE dns_zones SET serial=serial+1,status='pending' WHERE account_id=?", t.accountID)
	exec("INSERT INTO jobs(type,status,payload) SELECT 'dns.apply','queued',JSON_OBJECT('zoneId',id) FROM dns_zones WHERE account_id=?", t.accountID)
	undo := t.undo
	undo.Switched = false
	raw, jsonErr := json.Marshal(undo)
	if jsonErr != nil {
		return jsonErr
	}
	exec("UPDATE account_transfers SET undo_state=? WHERE id=?", raw, t.id)
	if err == nil {
		err = tx.Commit()
	}
	if err == nil {
		t.undo = undo
	}
	return err
}

// removeCopy deletes the account from one of the two servers and leaves the panel's records alone.
// Whatever another account of that server has now stays.
func (w *Worker) removeCopy(t *transfer, endpoint string) []string {
	node := t.fromNode
	if endpoint == t.to {
		node = t.toNode
	}
	var current int64
	var other int
	if err := w.Store.DB.QueryRow("SELECT node_id,(SELECT COUNT(*) FROM accounts b WHERE b.id<>a.id AND b.node_id=? AND (b.username=? OR b.home_dir=?)) FROM accounts a WHERE a.id=?", node, t.username, t.home, t.accountID).Scan(&current, &other); err != nil {
		return []string{err.Error()}
	}
	if current == node || other > 0 { // never the live account
		return []string{"an account with this name lives on that server"}
	}
	foreign := func(domain string) (bool, error) {
		var n int
		err := w.Store.DB.QueryRow(`SELECT (SELECT COUNT(*) FROM sites WHERE domain=? AND account_id<>? AND node_id=?)
			+(SELECT COUNT(*) FROM mail_domains m JOIN accounts a ON a.id=m.account_id WHERE m.domain=? AND m.account_id<>? AND a.node_id=?)
			+(SELECT COUNT(*) FROM dns_zones WHERE domain=? AND node_id=? AND (account_id IS NULL OR account_id<>?))`,
			domain, t.accountID, node, domain, t.accountID, node, domain, node, t.accountID).Scan(&n)
		return n > 0, err
	}
	own := func(list any) ([]string, error) {
		out := []string{}
		for _, domain := range anyStrings(list) {
			taken, err := foreign(domain)
			if err != nil {
				return nil, err
			}
			if !taken {
				out = append(out, domain)
			}
		}
		return out, nil
	}
	scope := map[string]any{}
	for key, value := range t.cleanup.Terminate {
		scope[key] = value
	}
	var err error
	for _, key := range []string{"domains", "zones"} {
		if scope[key], err = own(scope[key]); err != nil {
			return []string{err.Error()}
		}
	}
	// Nor a zone that lives on this server: an earlier move may have left it here.
	live, err := w.column("SELECT domain FROM dns_zones WHERE account_id=? AND node_id=?", t.accountID, node)
	if err != nil {
		return []string{err.Error()}
	}
	main, _ := scope["domain"].(string)
	scope["zones"] = slices.DeleteFunc(anyStrings(scope["zones"]), func(zone string) bool { return slices.Contains(live, any(zone)) })
	if slices.Contains(live, any(main)) {
		scope["keepZone"] = true
	}
	if taken, err := foreign(main); err != nil {
		return []string{err.Error()}
	} else if taken {
		scope["domain"] = ""
	}
	errs := []string{}
	for _, s := range t.cleanup.Services {
		if domain, _ := s.Payload["domain"].(string); s.Op == "mail.domain.delete" {
			taken, err := foreign(domain)
			if err != nil {
				return append(errs, err.Error())
			}
			if taken {
				continue
			}
		}
		if _, err := w.Agent.Call(endpoint, s.Op, s.Payload); err != nil {
			errs = append(errs, s.Op+": "+err.Error())
		}
	}
	if node == t.fromNode {
		// Mail that came while the domains were removed. What cannot go now must not be deleted.
		if err := w.forwardMail(t); err != nil {
			return append(errs, "mail kept for the account: "+err.Error())
		}
	}
	if len(errs) > 0 {
		return errs // the user stays, so that another try finds the rest
	}
	if _, err := w.Agent.Call(endpoint, "account.terminate", scope); err != nil {
		return []string{err.Error()}
	}
	if _, err := w.Agent.Call(endpoint, "account.dblock", map[string]any{"account": fmt.Sprintf("a%d", t.accountID), "action": "forget"}); err != nil {
		log.Printf("transfer %d: database locks: %v", t.id, err)
	}
	return nil
}

// jobAccountTransferUndo finishes a move that a panel restart cut off.
func (w *Worker) jobAccountTransferUndo(j *job) {
	t, err := w.loadTransfer(j.payload.TransferID)
	if err != nil {
		j.fail(err.Error())
		return
	}
	if t.status != "running" && t.status != "undoing" {
		j.done()
		return
	}
	if left := w.undoTransfer(t, "the move was interrupted"); left != "" {
		j.fail(left)
		return
	}
	j.finish("completed", "the account is on its old server again")
}

// releaseTransfers queues the way back for moves whose job is gone.
func (w *Worker) releaseTransfers() {
	_, _ = w.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) SELECT 'account.transfer.undo','queued',JSON_OBJECT('accountId',t.account_id,'transferId',t.id) FROM account_transfers t
		WHERE t.status IN ('running','undoing') AND t.created_at < UTC_TIMESTAMP(3) - INTERVAL 1 MINUTE
		AND NOT EXISTS (SELECT 1 FROM jobs j WHERE j.type IN ('account.transfer','account.transfer.undo') AND JSON_VALUE(j.payload,'$.transferId')=t.id
			AND (j.status IN ('queued','running') OR j.type='account.transfer.undo' AND j.finished_at > UTC_TIMESTAMP(3) - INTERVAL 10 MINUTE))`)
}

// jobAccountTransferClean deletes the old copy.
func (w *Worker) jobAccountTransferClean(j *job) {
	if err := w.cleanOldCopy(j.payload.AccountID); err != nil {
		j.fail(err.Error())
		return
	}
	j.done()
}

// cleanOldCopy deletes the copy that an account's move left on its old server, when there is one.
func (w *Worker) cleanOldCopy(accountID int64) error {
	ids, err := w.oldCopies("t.account_id=?", accountID)
	if err != nil {
		return err
	}
	for _, id := range ids {
		t, err := w.loadTransfer(id)
		if err != nil {
			return err
		}
		if err := w.removeOldZones(t); err != nil {
			return err
		}
		if errs := w.removeCopy(t, t.from); len(errs) > 0 {
			return fmt.Errorf("the old copy on %s: %s", t.fromName, strings.Join(errs, "; "))
		}
		if _, err := w.Store.DB.Exec("UPDATE account_transfers SET status='cleaned' WHERE id=?", id); err != nil {
			return err
		}
		_ = w.Store.Audit(0, "system", "account.transfer.cleaned", "account", strconv.FormatInt(accountID, 10), map[string]any{"node": t.fromNode, "username": t.username})
	}
	return nil
}

// removeOldZones removes the zones that moved with the account from a third server they were on: the
// old copy's own go with it.
func (w *Worker) removeOldZones(t *transfer) error {
	for id, node := range t.undo.Zones {
		if node == t.fromNode {
			continue
		}
		var domain, endpoint, name string
		err := w.Store.DB.QueryRow("SELECT z.domain,n.endpoint,n.name FROM dns_zones z JOIN nodes n ON n.id=? WHERE z.id=? AND z.node_id<>n.id", node, id).Scan(&domain, &endpoint, &name)
		if errors.Is(err, sql.ErrNoRows) { // the zone or that server is gone
			continue
		}
		if err == nil {
			_, err = w.Agent.Call(endpoint, "dns.remove", map[string]any{"domain": domain})
		}
		if err != nil {
			return fmt.Errorf("the DNS zone %s on %s: %w", domain, name, err)
		}
	}
	return nil
}

func (w *Worker) oldCopies(where string, args ...any) ([]int64, error) {
	rows, err := w.Store.DB.Query("SELECT t.id FROM account_transfers t JOIN nodes f ON f.id=t.from_node JOIN nodes n ON n.id=t.to_node WHERE t.status='moved' AND "+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ids := []int64{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// heldMailMu: a message taken by two runs would be delivered twice.
var heldMailMu sync.Mutex

// heldMailRuns is set while forwardHeldMail works, closing copies included.
var heldMailRuns atomic.Bool

// heldMailEvery is how often the mail that still reaches the old servers is brought over.
const heldMailEvery = 10 * time.Minute

// forwardHeldMail does it for every account with an old copy.
func (w *Worker) forwardHeldMail() {
	if !heldMailRuns.CompareAndSwap(false, true) { // a long run is still at it
		return
	}
	defer heldMailRuns.Store(false)
	ids, err := w.oldCopies("(f.is_local=1 OR f.status='online') AND (n.is_local=1 OR n.status='online')")
	if err != nil {
		log.Printf("mail of moved accounts: %v", err)
		return
	}
	// The panel forgot these copies while their server was away (api deleteOldCopy). They are still open
	// there; not when the account has moved back to that server since.
	forgotten, err := w.column(`SELECT t.id FROM account_transfers t JOIN accounts a ON a.id=t.account_id JOIN nodes f ON f.id=t.from_node
		WHERE t.status='forgotten' AND t.upload_id IS NOT NULL AND COALESCE(JSON_VALUE(t.undo_state,'$.closed'),'') NOT IN ('1','true') AND a.node_id<>t.from_node AND f.status='online'`)
	if err != nil {
		log.Printf("copies on servers that came back: %v", err)
	}
	for _, raw := range forgotten {
		if id, err := strconv.ParseInt(fmt.Sprint(raw), 10, 64); err == nil {
			ids = append(ids, id)
		}
	}
	for _, id := range ids {
		t, err := w.loadTransfer(id)
		if err == nil && t.lost() && !t.undo.Closed {
			err = w.closeReturned(t)
		}
		if err == nil && t.status == "moved" {
			err = w.forwardMail(t)
		}
		if err != nil {
			log.Printf("mail of moved account %d: %v", id, err)
		}
	}
}

// copyReturned reports whether a server that was replaced as lost answers again with a copy still open.
func (w *Worker) copyReturned() bool {
	var n int
	if err := w.Store.DB.QueryRow(`SELECT COUNT(*) FROM account_transfers t JOIN accounts a ON a.id=t.account_id JOIN nodes f ON f.id=t.from_node JOIN nodes n ON n.id=t.to_node
		WHERE (t.status='forgotten' OR t.status='moved' AND (n.is_local=1 OR n.status='online')) AND t.upload_id IS NOT NULL AND COALESCE(JSON_VALUE(t.undo_state,'$.closed'),'') NOT IN ('1','true') AND a.node_id<>t.from_node AND f.status='online'`).Scan(&n); err != nil {
		log.Printf("copies on servers that came back: %v", err)
	}
	return n > 0
}

// closeReturned closes the old copy of an account on a server that was replaced as lost and answers
// again: two servers must not both serve the account, take its mail or answer for its zones.
func (w *Worker) closeReturned(t *transfer) error {
	mailDomains, err := w.column("SELECT domain FROM mail_domains WHERE account_id=?", t.accountID)
	if err != nil {
		return err
	}
	if _, err := w.Agent.Call(t.from, "account.suspend", map[string]any{"username": t.username, "homeDir": t.home, "domain": t.domain, "mailDomains": mailDomains}); err != nil {
		return err
	}
	if err := w.databaseLocks(t.from, t.accountID, "lock"); err != nil {
		return fmt.Errorf("database users: %w", err)
	}
	w.showMovingPage(t)
	for _, zone := range anyStrings(t.cleanup.Terminate["zones"]) {
		var here int
		if err := w.Store.DB.QueryRow("SELECT COUNT(*) FROM dns_zones WHERE domain=? AND node_id=?", zone, t.fromNode).Scan(&here); err != nil {
			return err
		}
		if here == 0 {
			if _, err := w.Agent.Call(t.from, "dns.remove", map[string]any{"domain": zone}); err != nil {
				return fmt.Errorf("DNS zone %s: %w", zone, err)
			}
		}
	}
	t.undo.Closed = true
	_, err = w.Store.DB.Exec("UPDATE account_transfers SET undo_state=JSON_SET(undo_state,'$.closed',TRUE) WHERE id=?", t.id)
	return err
}

// forwardMail brings the mail the old copy keeps to the account's server, which delivers it.
func (w *Worker) forwardMail(t *transfer) error {
	heldMailMu.Lock()
	defer heldMailMu.Unlock()
	domains, err := w.column("SELECT domain FROM mail_domains WHERE account_id=?", t.accountID)
	if err != nil {
		return err
	}
	var username string // it may have been renamed since
	if err := w.Store.DB.QueryRow("SELECT username FROM accounts WHERE id=?", t.accountID).Scan(&username); err != nil {
		return err
	}
	for more := true; more; {
		packed, err := w.Agent.Call(t.from, "mail.spool.pack", map[string]any{"username": t.username})
		if err != nil {
			return err
		}
		archive, _ := packed["archivePath"].(string)
		if archive == "" {
			// And once more what the new server could not deliver the last time.
			_, err := w.Agent.Call(t.to, "mail.spool.unpack", map[string]any{"username": username})
			return err
		}
		more, _ = packed["more"].(bool)
		if err := w.forwardBatch(t, username, archive, packed["names"], domains); err != nil {
			return err
		}
	}
	return nil
}

func (w *Worker) forwardBatch(t *transfer, username, archive string, names any, domains []any) error {
	defer w.dropFetched(t.from, path.Base(archive))
	copied, err := w.copyArchive(t.from, t.to, archive, username, func(string, int) {})
	if err != nil {
		return err
	}
	defer w.dropFetched(t.to, copied)
	if _, err := w.Agent.Call(t.to, "mail.spool.unpack", map[string]any{"username": username, "archivePath": copied, "domains": domains}); err != nil {
		return err
	}
	_, err = w.Agent.Call(t.from, "mail.spool.drop", map[string]any{"username": t.username, "names": names})
	return err
}
