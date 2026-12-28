// Restore from destination: fetching an account's archive (api/backup_remote.go).

package worker

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"strings"
	"time"

	"otonopanel/v3/internal/security"
)

// fetchedPrefix marks an archive the agent fetched from a destination (agent backup_remote.go).
const fetchedPrefix = "fetched-"

// jobBackupFetch copies one archive from a destination and queues its restore. One at a time, and
// not while a restore waits (nextJobQuery): the server never holds every archive at once.
func (w *Worker) jobBackupFetch(j *job) {
	id := j.payload.MigrationID
	fail := func(message string) {
		if r := []rune(message); len(r) > 900 { // a longer one is refused, and the status with it
			message = string(r[:900])
		}
		_, _ = w.Store.DB.Exec("UPDATE migrations SET status='failed',message=?,finished_at=UTC_TIMESTAMP(3) WHERE id=?", message, id)
		j.fail(message)
	}
	var name, username, typ string
	var config, secret []byte
	if err := w.Store.DB.QueryRow("SELECT m.archive_path,m.username,d.type,d.config,d.secret FROM migrations m JOIN backup_destinations d ON d.id=? WHERE m.id=?", j.payload.DestinationID, id).
		Scan(&name, &username, &typ, &config, &secret); err != nil {
		fail("the destination is gone: " + err.Error())
		return
	}
	var endpoint string
	if err := w.Store.ControlEndpoint(&endpoint); err != nil {
		fail(err.Error())
		return
	}
	_, _ = w.Store.DB.Exec("UPDATE migrations SET status='running',progress=5,message='fetching the backup from the destination' WHERE id=?", id)
	var accountID, node int64 // node 0: the panel's own server
	var domain, own string
	known := w.Store.DB.QueryRow("SELECT a.id,a.domain,IF(n.is_local=1,0,n.id),n.endpoint FROM accounts a JOIN nodes n ON n.id=a.node_id WHERE a.username=? AND a.status<>'terminated'", username).Scan(&accountID, &domain, &node, &own) == nil
	call, err := w.fetchCall(typ, config, secret, path.Base(name), j.payload.DestinationID)
	if err != nil {
		fail(err.Error())
		return
	}
	// The account's server first: it encrypted the backup with its own key, and nothing has to be
	// copied. Then the panel's. A local folder is another one on each server, so all of them are asked.
	servers := []fetchServer{{0, "the panel's server", endpoint}}
	if node != 0 {
		servers = append([]fetchServer{{node, "the account's own server", own}}, servers...)
	}
	if typ == "local" {
		others, err := w.otherFetchServers(node)
		if err != nil {
			fail(err.Error())
			return
		}
		servers = append(servers, others...)
	}
	var result map[string]any
	problems := []string{}
	for _, server := range servers {
		if result, err = w.Agent.Call(server.endpoint, "backup.destination", call); err == nil {
			node, endpoint = server.id, server.endpoint
			break
		}
		j.log.step("not fetched by %s: %v", server.name, err)
		problems = append(problems, server.name+": "+err.Error())
		// It may have finished although its answer was lost: no decrypted copy stays there.
		w.dropFetched(server.endpoint, fetchedPrefix+strings.TrimSuffix(path.Base(name), ".enc"))
	}
	if err != nil {
		if len(problems) == 1 {
			fail(err.Error())
			return
		}
		fail(strings.Join(problems, "; "))
		return
	}
	archive, _ := result["path"].(string)
	if !known {
		restore, err := w.RestoreNew(j.payload.RestoreAs, archive, node, 0, j.payload.NodeID, nil)
		if err != nil {
			w.dropFetched(endpoint, archive)
			fail("fetched, but not restored: " + err.Error())
			return
		}
		_, _ = w.Store.DB.Exec("UPDATE migrations SET status='completed',progress=100,message=?,finished_at=UTC_TIMESTAMP(3) WHERE id=?", fmt.Sprintf("fetched; the account is made by migration %d", restore), id)
		j.done()
		return
	}
	// The account has its panel records, as after a panel restore: the same restore as of an uploaded
	// archive over an account (api createMigrationRestore), which copies it to the account's server when
	// it is not there. The agent checks whose archive it is.
	_, err = w.Store.DB.Exec("UPDATE migrations SET status='queued',progress=20,message='fetched; waiting for the restore',archive_path=?,account_id=?,domain=?,node_id=NULLIF(?,0) WHERE id=?", archive, accountID, domain, node, id)
	if err == nil {
		_, err = w.Store.DB.Exec("INSERT INTO jobs(type,status,payload) VALUES ('migration.restore','queued',?)", fmt.Sprintf(`{"migrationId":%d,"accountId":%d,"existing":true,"exact":true}`, id, accountID))
	}
	if err != nil {
		w.dropFetched(endpoint, archive)
		fail(err.Error())
		return
	}
	j.done()
}

// fetchServer is a server that may have the archive; id 0 is the panel's own.
type fetchServer struct {
	id             int64
	name, endpoint string
}

// otherFetchServers are the servers for accounts besides the panel's own and except, those that answer.
func (w *Worker) otherFetchServers(except int64) ([]fetchServer, error) {
	rows, err := w.Store.DB.Query("SELECT id,name,endpoint FROM nodes WHERE is_local=0 AND id<>? AND role<>'dns' AND status NOT IN ('joining','offline') AND replaced_by IS NULL ORDER BY id", except)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := []fetchServer{}
	for rows.Next() {
		var s fetchServer
		if err := rows.Scan(&s.id, &s.name, &s.endpoint); err != nil {
			return nil, err
		}
		list = append(list, s)
	}
	return list, rows.Err()
}

// fetchCall is the agent call that fetches an archive from a destination. The panel's copy of the key
// an encrypted one was made with opens it on any server; without a copy the server tries its own.
func (w *Worker) fetchCall(typ string, config, secret []byte, name string, destination int64) (map[string]any, error) {
	var cfg map[string]any
	_ = json.Unmarshal(config, &cfg)
	sec, err := security.OpenDestination(secret)
	if err != nil {
		return nil, fmt.Errorf("the destination's login does not open: %w", err)
	}
	call := map[string]any{"action": "fetch", "type": typ, "config": cfg, "secret": sec, "name": name}
	if strings.HasSuffix(name, ".enc") {
		var sealed string
		err := w.Store.DB.QueryRow(`SELECT k.backup_key FROM backup_uploads u JOIN backup_keys k ON k.id=u.key_id
			WHERE u.destination_id=? AND SUBSTRING_INDEX(u.remote_path,'/',-1)=? ORDER BY u.id DESC LIMIT 1`, destination, name).Scan(&sealed)
		if errors.Is(err, sql.ErrNoRows) {
			return call, nil
		}
		if err == nil {
			call["backupKey"], err = security.OpenNodeKey(sealed)
		}
		if err != nil {
			return nil, fmt.Errorf("the panel's copy of the backup key: %w", err)
		}
	}
	return call, nil
}

// keepBackupKey keeps a sealed copy of the key a server encrypted an upload with, and notes it on the
// upload. A server that was installed again has a new key: its older copies stay, for the archives
// made with them. The panel's own server's key is in the panel backup.
//
// The server's other uploads without a key (from before the panel kept keys, or when this failed) get
// it only when they were finished after the server got the key. An older one was made with a key the
// panel never saw: naming this one would promise a restore that cannot open the archive.
func (w *Worker) keepBackupKey(endpoint string, upload int64) error {
	var node int64
	err := w.Store.DB.QueryRow("SELECT id FROM nodes WHERE endpoint=? AND is_local=0", endpoint).Scan(&node)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	result, err := w.Agent.Call(endpoint, "backup.destination", map[string]any{"action": "key"})
	if err != nil {
		return err
	}
	key, _ := result["key"].(string)
	if key == "" {
		return errors.New("the server gave no key")
	}
	rows, err := w.Store.DB.Query("SELECT id,backup_key FROM backup_keys WHERE node_id=? ORDER BY id", node)
	if err != nil {
		return err
	}
	defer rows.Close()
	var id, others int64
	for rows.Next() {
		var had int64
		var sealed string
		if err := rows.Scan(&had, &sealed); err != nil {
			return err
		}
		if text, err := security.OpenNodeKey(sealed); err == nil && text == key {
			id = had
		} else {
			others++
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if id == 0 {
		res, err := w.Store.DB.Exec("INSERT INTO backup_keys(node_id,backup_key) VALUES (?,?)", node, security.SealNodeKey(key))
		if err != nil {
			return err
		}
		id, _ = res.LastInsertId()
	}
	// An agent from before 3.0.9 does not say since when: only this upload gets the key then.
	// shortcut: the two clocks are compared as they are, so an upload within their difference of the key's first second stays without it.
	if since, ok := result["since"].(float64); ok && since > 0 {
		if _, err := w.Store.DB.Exec(`UPDATE backup_uploads u JOIN backups b ON b.id=u.backup_id SET u.key_id=?
			WHERE u.key_id IS NULL AND u.status='completed' AND u.remote_path LIKE '%.enc' AND b.node_id=? AND u.finished_at>?`, id, node, time.Unix(int64(since), 0).UTC()); err != nil { // not FROM_UNIXTIME: that answers in the session's time zone
			return err
		}
	}
	_, err = w.Store.DB.Exec("UPDATE backup_uploads SET key_id=? WHERE id=?", id, upload)
	return err
}

// noBackupKey is what an upload's job ends with when the panel got no copy of the key.
func noBackupKey(err error) string {
	return "uploaded, but the panel has no copy of this server's backup key: until the server's next encrypted upload this archive opens only on that server (" + err.Error() + ")"
}

// dropFetched removes an archive from this server once it is restored. One the administrator
// uploaded or copied here stays.
func (w *Worker) dropFetched(endpoint, archive string) {
	if name := path.Base(archive); strings.HasPrefix(name, fetchedPrefix) {
		_, _ = w.Agent.Call(endpoint, "backup.destination", map[string]any{"action": "drop", "name": name})
	}
}
