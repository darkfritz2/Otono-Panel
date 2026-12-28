package api

// Replacing a server that is gone for good: its accounts come back on another server from their last
// uploaded backups, its DNS zones move there at once (administrators; docs/REMOTE_NODES.md). The
// accounts go through the ordinary move (internal/worker/transfer.go) with nothing asked of the old
// server.

import (
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net/http"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"otonopanel/v3/internal/security"
	"otonopanel/v3/internal/store"
	"otonopanel/v3/internal/worker"
)

// lostAccount is an account on a server that is gone: what it can be restored from, and what is in
// the way, in general and by target server.
type lostAccount struct {
	ID          int64              `json:"id"`
	Domain      string             `json:"domain"`
	BackupAt    *time.Time         `json:"backupAt"`
	Destination string             `json:"destination"`
	Problems    []string           `json:"problems"`
	On          map[int64][]string `json:"on"`
	status      string
	upload      int64
}

// lostKeyProblem is also what the page offers the key form for (nodes.js).
const lostKeyProblem = "Its backup is encrypted with a key that only the lost server had"

// lostServer answers and returns false unless the server may be given up: another one than the
// panel's, for accounts, and silent. It is asked now: the status can be minutes old.
func (s *Server) lostServer(w http.ResponseWriter, id int64) (name string, ok bool) {
	var endpoint, role, status, hostname string
	var local bool
	err := s.Store.DB.QueryRow("SELECT name,endpoint,role,status,hostname,is_local FROM nodes WHERE id=?", id).Scan(&name, &endpoint, &role, &status, &hostname, &local)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		writeError(w, 404, "not_found", "Server not found")
	case err != nil:
		writeError(w, 500, "internal_error", err.Error())
	case local || role == store.DNSRole || status == "joining" && hostname == "":
		writeError(w, 409, "conflict", "Only another server for accounts that has joined can be replaced")
	case status == "online":
		writeError(w, 409, "conflict", "The server "+name+" answers: move its accounts to another server instead (Accounts, Move to another server)")
	default:
		if _, err := s.Agent.Call(endpoint, "node.ping", map[string]any{}); err == nil {
			writeError(w, 409, "conflict", "The server "+name+" answers again: nothing was changed")
			return name, false
		}
		return name, true
	}
	return name, false
}

// lostAccounts lists the accounts of a server that is gone.
func (s *Server) lostAccounts(id int64) ([]lostAccount, error) {
	rows, err := s.Store.DB.Query("SELECT id,domain,status FROM accounts WHERE node_id=? ORDER BY domain", id)
	if err != nil {
		return nil, err
	}
	accounts := []lostAccount{}
	for rows.Next() {
		a := lostAccount{Problems: []string{}, On: map[int64][]string{}}
		if err := rows.Scan(&a.ID, &a.Domain, &a.status); err != nil {
			rows.Close()
			return nil, err
		}
		accounts = append(accounts, a)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range accounts {
		if err := s.lostAccountState(&accounts[i]); err != nil {
			return nil, err
		}
	}
	return accounts, nil
}

func (s *Server) lostAccountState(a *lostAccount) error {
	problem := func(text string) { a.Problems = append(a.Problems, text) }
	var home string
	var busy, external int
	err := s.Store.DB.QueryRow(`SELECT a.home_dir,
		(SELECT COUNT(*) FROM jobs j WHERE j.status IN ('queued','running') AND `+worker.JobAccountSQL("j.payload")+`=a.id),
		(SELECT COUNT(*) FROM database_locations l WHERE l.name IN (SELECT name FROM account_databases WHERE account_id=a.id UNION SELECT db_name FROM app_services WHERE account_id=a.id))
		FROM accounts a WHERE a.id=?`, a.ID).Scan(&home, &busy, &external)
	if err != nil {
		return err
	}
	if a.status != "active" && a.status != "suspended" {
		problem("The account is " + a.status)
	}
	if !strings.HasPrefix(home, "/home/") {
		problem("Its home is not under /home: the other server may not have that disk")
	}
	if busy > 0 {
		problem("A job of this account is still running or waiting (Jobs)")
	}
	if external > 0 {
		problem("It has databases on an external database server. Such an account cannot be moved yet")
	}
	var remote string
	var made time.Time
	var key bool
	err = s.Store.DB.QueryRow(`SELECT u.id,u.remote_path,d.name,b.created_at,EXISTS(SELECT 1 FROM backup_keys k WHERE k.id=u.key_id) FROM backup_uploads u JOIN backups b ON b.id=u.backup_id JOIN backup_destinations d ON d.id=u.destination_id
		WHERE b.account_id=? AND b.type='account' AND u.status='completed' ORDER BY b.created_at DESC,u.id DESC LIMIT 1`, a.ID).Scan(&a.upload, &remote, &a.Destination, &made, &key)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		problem("No backup of it was uploaded to a destination: its files, mail and databases are gone with the server")
	case err != nil:
		return err
	case !remoteArchiveRE.MatchString(path.Base(remote)):
		problem("Its last uploaded backup is not one the panel can restore from")
	case strings.HasSuffix(remote, ".enc") && !key:
		problem(lostKeyProblem)
	default:
		a.BackupAt = &made
	}
	targets, err := s.transferTargets(a.ID)
	if err != nil {
		return err
	}
	for _, t := range targets {
		a.On[t.ID] = t.Problems
	}
	rows, err := s.Store.DB.Query("SELECT from_node FROM account_transfers WHERE account_id=? AND status='moved'", a.ID)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var node int64
		if err := rows.Scan(&node); err != nil {
			return err
		}
		if _, ok := a.On[node]; ok {
			a.On[node] = append(a.On[node], "The old copy from an earlier move is on this server: choose another one")
		}
	}
	return rows.Err()
}

// nodeReplacement: GET /api/nodes/{id}/replace. What would come back, from when, and where.
func (s *Server) nodeReplacement(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid node")
		return
	}
	extendWriteDeadline(w, time.Minute)
	name, ok := s.lostServer(w, id)
	if !ok {
		return
	}
	accounts, err := s.lostAccounts(id)
	servers := []map[string]any{}
	signed := []string{}
	if err == nil {
		err = s.eachPair("SELECT id,name FROM nodes WHERE id<>? AND status<>'joining' AND role NOT IN ('dns','panel') AND replaced_by IS NULL ORDER BY is_local,id", func(node, name string) {
			servers = append(servers, map[string]any{"id": node, "name": name})
		}, id)
	}
	if err == nil {
		err = s.eachPair("SELECT domain,'' FROM dns_zones WHERE dnssec_enabled=1 AND node_id=? ORDER BY domain", func(domain, _ string) {
			signed = append(signed, domain)
		}, id)
	}
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"name": name, "accounts": accounts, "servers": servers, "signed": signed})
}

// backupKeyRE is the form of a server's backup key (/etc/otono/backup.key), as the agent checks it.
var backupKeyRE = regexp.MustCompile(`^[A-Za-z0-9+/]{43}=$`)

// giveBackupKey: POST /api/nodes/{id}/backup-key {key, password}. The key of a server whose
// encrypted uploads the panel has no key for: they were made before the panel kept the servers'
// keys, or the copy failed. The administrator has it from the old server's /etc/otono/backup.key.
// On a server that answers, only uploads marked as made with a lost key get it: the others still
// open with the server's own key.
func (s *Server) giveBackupKey(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid node")
		return
	}
	if sessionFrom(r) == nil {
		writeError(w, 403, "session_required", "Sign in to the panel for this")
		return
	}
	var body struct {
		Key      string `json:"key"`
		Password string `json:"password"`
	}
	if !decode(w, r, &body) {
		return
	}
	key := strings.TrimSpace(body.Key)
	if !backupKeyRE.MatchString(key) {
		writeError(w, 400, "validation_failed", "A backup key is one line of 44 letters, digits, + and /, ending in =: the content of /etc/otono/backup.key on the old server")
		return
	}
	var name, status string
	var local bool
	switch err := s.Store.DB.QueryRow("SELECT name,status,is_local FROM nodes WHERE id=?", id).Scan(&name, &status, &local); {
	case errors.Is(err, sql.ErrNoRows):
		writeError(w, 404, "not_found", "Server not found")
		return
	case err != nil:
		writeError(w, 500, "internal_error", err.Error())
		return
	case local:
		writeError(w, 409, "conflict", "The panel's own server has its key in the panel backup")
		return
	}
	if !s.confirmPassword(w, r, currentUser(r), body.Password) {
		return
	}
	// shortcut: the key is not tried on an archive (that needs a download); a wrong one fails the restore with "bad key", and typing again replaces it.
	sealed := security.SealNodeKey(key)
	var keyID int64
	err := s.Store.DB.QueryRow("SELECT id FROM backup_keys WHERE node_id=? AND typed=1 ORDER BY id LIMIT 1", id).Scan(&keyID)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		var res sql.Result
		if res, err = s.Store.DB.Exec("INSERT INTO backup_keys(node_id,backup_key,typed) VALUES (?,?,1)", id, sealed); err == nil {
			keyID, _ = res.LastInsertId()
		}
	case err == nil:
		_, err = s.Store.DB.Exec("UPDATE backup_keys SET backup_key=? WHERE id=?", sealed, keyID)
	}
	var uploads int64
	if err == nil {
		_, err = s.Store.DB.Exec(`UPDATE backup_uploads u JOIN backups b ON b.id=u.backup_id SET u.key_id=?
			WHERE b.node_id=? AND u.remote_path LIKE '%.enc' AND (u.key_id=0 OR u.key_id IS NULL AND ?<>'online')`, keyID, id, status)
		if err == nil {
			err = s.Store.DB.QueryRow("SELECT COUNT(*) FROM backup_uploads WHERE key_id=?", keyID).Scan(&uploads)
		}
	}
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, "admin", "node.backup_key", "node", name, map[string]any{"uploads": uploads})
	writeJSON(w, 200, map[string]any{"ok": true, "uploads": uploads})
}

// replaceNode: POST /api/nodes/{id}/replace {nodeId, password}. May be sent again: accounts that came
// back are on the other server by then, the rest is tried again.
func (s *Server) replaceNode(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid node")
		return
	}
	if sessionFrom(r) == nil {
		writeError(w, 403, "session_required", "Sign in to the panel for this")
		return
	}
	var body struct {
		NodeID   int64  `json:"nodeId"`
		Password string `json:"password"`
	}
	if !decode(w, r, &body) {
		return
	}
	extendWriteDeadline(w, 5*time.Minute)
	name, ok := s.lostServer(w, id)
	if !ok {
		return
	}
	var target string
	if err := s.Store.DB.QueryRow("SELECT name FROM nodes WHERE id=? AND id<>? AND (status='online' OR is_local=1) AND role NOT IN ('dns','panel') AND replaced_by IS NULL", body.NodeID, id).Scan(&target); err != nil {
		writeError(w, 400, "invalid_node", "Select another server for accounts that answers")
		return
	}
	if !s.confirmPassword(w, r, currentUser(r), body.Password) {
		return
	}
	accounts, err := s.lostAccounts(id)
	var before sql.NullInt64
	if err == nil {
		err = s.Store.DB.QueryRow("SELECT replaced_by FROM nodes WHERE id=?", id).Scan(&before)
	}
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	// Moving the zones and turning DNSSEC off helps nobody when no site comes back.
	if len(accounts) > 0 && !before.Valid && !slices.ContainsFunc(accounts, func(a lostAccount) bool { return len(a.Problems)+len(a.On[body.NodeID]) == 0 }) {
		writeError(w, 409, "not_possible", "None of its accounts can come back on "+target+", so nothing was changed. The list says why for each")
		return
	}
	if err := s.leaveServer(id, body.NodeID); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	queued, skipped := []string{}, []map[string]any{}
	for _, a := range accounts {
		problems := append(a.Problems, a.On[body.NodeID]...)
		if len(problems) == 0 {
			if _, err := s.queueTransfer(a.ID, body.NodeID, true, a.upload); err != nil {
				problems = append(problems, err.Error())
			}
		}
		if len(problems) > 0 {
			skipped = append(skipped, map[string]any{"domain": a.Domain, "problems": problems})
		} else {
			queued = append(queued, a.Domain)
		}
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "node.replace", "node", security.Itoa(id), map[string]any{"server": name, "by": target, "accounts": len(queued), "left": len(skipped), "ip": clientIP(r)})
	writeJSON(w, 202, map[string]any{"queued": queued, "skipped": skipped})
}

// leaveServer gives up a server that is gone: the settings pages and the other name servers no longer
// ask it, and its zones are answered by another server. May run twice.
func (s *Server) leaveServer(id, target int64) error {
	tx, err := s.Store.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// The keys of a signed zone are gone with the server. A zone whose account lives elsewhere (an
	// earlier move left it here) goes to that account's server.
	for _, q := range []struct {
		text string
		args []any
	}{
		{"UPDATE nodes SET replaced_by=?,new_accounts=0 WHERE id=?", []any{target, id}},
		// Given up on purpose: Home and the alerts stop naming it (monitoring leaves it out from now on).
		{"UPDATE monitor_events SET resolved_at=UTC_TIMESTAMP(3) WHERE node_id=? AND resolved_at IS NULL", []any{id}},
		{`UPDATE dns_zones z LEFT JOIN accounts a ON a.id=z.account_id SET z.node_id=IF(a.node_id IS NULL OR a.node_id=?,?,a.node_id),
			z.dnssec_enabled=0,z.status='pending',z.serial=z.serial+1 WHERE z.node_id=?`, []any{id, target, id}},
	} {
		if _, err := tx.Exec(q.text, q.args...); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	// First the other name servers forget the copies they have from the lost server: a zone they still
	// hold from it would not be taken from the new one.
	if err := s.syncDNSCluster(); err != nil {
		log.Printf("DNS copies after server %d was replaced: %v", id, err)
	}
	if _, err := s.Store.DB.Exec("INSERT INTO jobs(type,status,payload) SELECT 'dns.apply','queued',JSON_OBJECT('zoneId',id) FROM dns_zones WHERE status='pending'"); err != nil {
		return err
	}
	s.republishReverseZones()
	return nil
}

// takeBackServer undoes leaveServer for a server that answers again after all: the zones of the accounts
// that are still on it go back to it. DNSSEC stays off: the administrator signs the zones again.
func (s *Server) takeBackServer(id, by int64) error {
	returnedZonesMu.Lock()
	defer returnedZonesMu.Unlock()
	var endpoint string
	if err := s.Store.DB.QueryRow("SELECT endpoint FROM nodes WHERE id=?", by).Scan(&endpoint); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	zones := map[int64]string{}
	err := s.eachPair("SELECT z.id,z.domain FROM dns_zones z JOIN accounts a ON a.id=z.account_id WHERE a.node_id=? AND z.node_id=?", func(zone, domain string) {
		if n, err := strconv.ParseInt(zone, 10, 64); err == nil {
			zones[n] = domain
		}
	}, id, by)
	if err != nil {
		return err
	}
	for zone, domain := range zones {
		// Off the other server first: two servers must not both answer for it with a copy of their own.
		if _, err := s.Agent.Call(endpoint, "dns.remove", map[string]any{"domain": domain}); err != nil {
			return fmt.Errorf("the DNS zone %s: %w", domain, err)
		}
		if _, err := s.Store.DB.Exec("UPDATE dns_zones SET node_id=?,status='pending',serial=serial+1 WHERE id=?", id, zone); err != nil {
			return err
		}
	}
	if _, err := s.Store.DB.Exec("UPDATE nodes SET replaced_by=NULL,new_accounts=1 WHERE id=?", id); err != nil {
		return err
	}
	if err := s.syncDNSCluster(); err != nil {
		log.Printf("DNS copies after server %d was taken back: %v", id, err)
	}
	// Every zone that waits there, not only this run's: a try that stopped half way had moved some.
	if _, err := s.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) SELECT 'dns.apply','queued',JSON_OBJECT('zoneId',z.id)
		FROM dns_zones z JOIN accounts a ON a.id=z.account_id WHERE a.node_id=? AND z.node_id=? AND z.status='pending'`, id, id); err != nil {
		return err
	}
	// It is a server like the others again: what it missed while it was held back (nodeOnline).
	var own string
	if err := s.Store.DB.QueryRow("SELECT endpoint FROM nodes WHERE id=?", id).Scan(&own); err != nil {
		return err
	}
	s.readNodeStack(id, own) // which settings it takes depends on its web server and PHP versions
	s.nodeDNS(own)
	go worker.ReplaySettings(s.Store, s.Agent, id)
	return nil
}

// returnedZonesMu: taking a server back writes its zones again, and must not run into the removal
// of those same zones that started when it came back.
var returnedZonesMu sync.Mutex

// withdrawMovedZones runs when a server that was replaced as lost answers again. The zones of the
// accounts that stayed on it were given to another server (leaveServer), but its own name server still
// has their files: two servers would answer for one domain, and a record changed since would differ.
// Its copies go; taking the server back writes them again from the panel's records.
func (s *Server) withdrawMovedZones(id int64, endpoint string) {
	returnedZonesMu.Lock()
	defer returnedZonesMu.Unlock()
	var domains []string
	err := s.eachPair("SELECT z.id,z.domain FROM dns_zones z JOIN accounts a ON a.id=z.account_id WHERE a.node_id=? AND z.node_id<>?", func(_, domain string) {
		domains = append(domains, domain)
	}, id, id)
	if err != nil {
		log.Printf("zones of the returned server %d: %v", id, err)
		return
	}
	for _, domain := range domains {
		if _, err := s.Agent.Call(endpoint, "dns.remove", map[string]any{"domain": domain}); err != nil {
			// shortcut: tried again only when the server next comes back online; a round of its own when that is seen.
			log.Printf("zone %s on the returned server %d stays: %v", domain, id, err)
		}
	}
}

// republishReverseZones sends the reverse zones to the server that serves them now.
func (s *Server) republishReverseZones() {
	ids := []int64{}
	rows, err := s.Store.DB.Query("SELECT id FROM reverse_zones")
	if err != nil {
		log.Printf("reverse zones: %v", err)
		return
	}
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()
	for _, id := range ids {
		var endpoint string
		payload, err := s.reverseZonePayload(id)
		if err == nil {
			err = s.Store.SettingEndpoint("dns.apply", payload, &endpoint)
		}
		if err == nil {
			_, err = s.Agent.Call(endpoint, "dns.apply", payload)
		}
		if err != nil {
			log.Printf("reverse zone %d: %v", id, err)
		}
	}
}

// queueTransfer starts a move: the transfer, the account's state and the job, or none of them. upload
// is the backup to restore from when the old server is gone, else 0. sql.ErrNoRows: the state changed.
func (s *Server) queueTransfer(id, target int64, moveDNS bool, upload int64) (int64, error) {
	// An account from before the server's address was known has 127.0.0.1; its DNS records have the real one.
	var from, node, status, to string
	var local, toLocal bool
	if err := s.Store.DB.QueryRow("SELECT a.ip_address,n.address,n.is_local,a.status FROM accounts a JOIN nodes n ON n.id=a.node_id WHERE a.id=?", id).Scan(&from, &node, &local, &status); err != nil {
		return 0, err
	}
	if worker.PublicAddress(from) == "" {
		if from = node; local {
			from = s.serverIP()
		}
	}
	if err := s.Store.DB.QueryRow("SELECT address,is_local FROM nodes WHERE id=?", target).Scan(&to, &toLocal); err != nil {
		return 0, err
	}
	if toLocal {
		to = s.serverIP()
	}
	if to = worker.PublicAddress(to); to == "" {
		return 0, errors.New("the panel does not know a public address of the new server")
	}
	if status != "active" && (upload == 0 || status != "suspended") {
		return 0, sql.ErrNoRows
	}
	engine := s.defaultEngine(target)
	tx, err := s.Store.DB.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	res, err := tx.Exec("UPDATE accounts SET status='transferring',updated_at=UTC_TIMESTAMP(3) WHERE id=? AND status=? AND node_id<>?", id, status, target)
	if err != nil {
		return 0, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return 0, sql.ErrNoRows
	}
	undo := "{}"
	if status == "suspended" { // restored open, then suspended again (transfer.go)
		undo = `{"status":"suspended"}`
		if _, err := tx.Exec("UPDATE sites SET status='active' WHERE account_id=? AND status='suspended'", id); err != nil {
			return 0, err
		}
	}
	res, err = tx.Exec(`INSERT INTO account_transfers(account_id,from_node,to_node,username,home_dir,from_ip,to_ip,engine,move_dns,upload_id,undo_state) SELECT id,node_id,?,username,home_dir,?,?,?,?,NULLIF(?,0),? FROM accounts WHERE id=?`,
		target, from, to, engine, moveDNS, upload, undo, id)
	if err != nil {
		return 0, err
	}
	transfer, _ := res.LastInsertId()
	res, err = tx.Exec("INSERT INTO jobs(type,status,payload) VALUES ('account.transfer','queued',JSON_OBJECT('accountId',?,'transferId',?))", id, transfer)
	if err != nil {
		return 0, fmt.Errorf("queue the move: %w", err)
	}
	job, _ := res.LastInsertId()
	return job, tx.Commit()
}
