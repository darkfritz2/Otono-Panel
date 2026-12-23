package api

// Moving an account to another server of the panel (administrators; internal/worker/transfer.go,
// docs/REMOTE_NODES.md).

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"otonopanel/v3/internal/security"
	"otonopanel/v3/internal/worker"
)

// transferTarget is a server an account could move to, and what is in the way.
type transferTarget struct {
	ID       int64    `json:"id"`
	Name     string   `json:"name"`
	Address  string   `json:"address"`
	Problems []string `json:"problems"`
}

// oldCopy is the copy of an account on the server it was on before.
type oldCopy struct {
	Server  string    `json:"server"`
	Away    bool      `json:"away"` // that server does not answer
	MovedAt time.Time `json:"movedAt"`
	node    int64
}

func (s *Server) accountOldCopy(accountID int64) (*oldCopy, error) {
	c := &oldCopy{}
	err := s.Store.DB.QueryRow(`SELECT n.id,n.name,n.is_local=0 AND n.status<>'online',t.finished_at FROM account_transfers t JOIN nodes n ON n.id=t.from_node WHERE t.account_id=? AND t.status='moved' ORDER BY t.id DESC LIMIT 1`, accountID).Scan(&c.node, &c.Server, &c.Away, &c.MovedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return c, err
}

// transferAccountProblems is what keeps the account from moving anywhere. dnssec: one of its zones is
// signed, so the zones cannot go along: the keys stay on the server that signs.
func (s *Server) transferAccountProblems(id int64) (problems []string, dnssec bool, err error) {
	var status, home string
	var busy, external, signed, unready int
	// A database on an external database server: the copy would be made in the same place.
	err = s.Store.DB.QueryRow(`SELECT a.status,a.home_dir,
		(SELECT COUNT(*) FROM jobs j WHERE j.status IN ('queued','running') AND `+worker.JobAccountSQL("j.payload")+`=a.id),
		(SELECT COUNT(*) FROM database_locations l WHERE l.name IN (SELECT name FROM account_databases WHERE account_id=a.id UNION SELECT db_name FROM app_services WHERE account_id=a.id)),
		(SELECT COUNT(*) FROM dns_zones z WHERE z.account_id=a.id AND z.dnssec_enabled=1),
		(SELECT COUNT(*) FROM account_databases d WHERE d.account_id=a.id AND (d.status<>'active' OR d.engine='postgres'))
		FROM accounts a WHERE a.id=?`, id).Scan(&status, &home, &busy, &external, &signed, &unready)
	if err != nil {
		return nil, false, err
	}
	problems = []string{}
	if status != "active" {
		problems = append(problems, "The account is "+status+": it must be active")
	}
	if !strings.HasPrefix(home, "/home/") {
		problems = append(problems, "Move its home to /home first (Move home): the other server may not have that disk")
	}
	if busy > 0 {
		problems = append(problems, "A job of this account is still running or waiting (Jobs)")
	}
	if external > 0 {
		problems = append(problems, "It has databases on an external database server. Such an account cannot be moved yet")
	}
	if unready > 0 { // the copy leaves them out, and they would go with the old one
		problems = append(problems, "One of its databases is not active, or is a PostgreSQL one: repair or delete it first (Databases)")
	}
	old, err := s.accountOldCopy(id)
	if err != nil {
		return nil, false, err
	}
	if old != nil {
		problems = append(problems, "Delete its old copy on "+old.Server+" first")
	}
	return problems, signed > 0, nil
}

// transferTargets are the other servers. engine is the one the account's sites get there.
func (s *Server) transferTargets(id int64) ([]transferTarget, error) {
	type site struct{ version, domain string }
	sites := []site{}
	rows, err := s.Store.DB.Query("SELECT DISTINCT php_version,MIN(domain) FROM sites WHERE account_id=? AND php_version<>'' AND COALESCE(redirect_to,'')='' GROUP BY php_version", id)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var v site
		if err := rows.Scan(&v.version, &v.domain); err != nil {
			rows.Close()
			return nil, err
		}
		sites = append(sites, v)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows, err = s.Store.DB.Query(`SELECT n.id,n.name,n.address,n.is_local,n.status,n.new_accounts FROM nodes n JOIN accounts a ON a.id=? WHERE n.id<>a.node_id AND n.status<>'joining' AND n.role<>'dns' ORDER BY n.is_local DESC,n.name`, id)
	if err != nil {
		return nil, err
	}
	type node struct {
		transferTarget
		local, open bool
		status      string
	}
	nodes := []node{}
	for rows.Next() {
		var n node
		if err := rows.Scan(&n.ID, &n.Name, &n.Address, &n.local, &n.status, &n.open); err != nil {
			rows.Close()
			return nil, err
		}
		nodes = append(nodes, n)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := []transferTarget{}
	for _, n := range nodes {
		n.Problems = []string{}
		if n.Address = worker.PublicAddress(n.Address); n.local {
			n.Address = worker.PublicAddress(s.serverIP())
		}
		if n.Address == "" {
			n.Problems = append(n.Problems, "The panel does not know a public address of this server")
		}
		if !n.open {
			n.Problems = append(n.Problems, "This server takes no new accounts (Servers page)")
		}
		if !n.local && n.status != "online" {
			n.Problems = append(n.Problems, "This server does not answer")
		} else {
			engine := s.defaultEngine(n.ID)
			for _, v := range sites {
				if !s.phpAvailable(n.ID, v.version, engine) {
					n.Problems = append(n.Problems, fmt.Sprintf("PHP %s is not installed on this server (used by %s)", v.version, v.domain))
				}
			}
		}
		out = append(out, n.transferTarget)
	}
	return out, nil
}

// accountTransfer: GET /api/accounts/{id}/transfer. Where the account can go, and its old copy.
func (s *Server) accountTransfer(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid account")
		return
	}
	problems, dnssec, err := s.transferAccountProblems(id)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, 404, "not_found", "Account not found")
		return
	}
	var servers []transferTarget
	var old *oldCopy
	if err == nil {
		servers, err = s.transferTargets(id)
	}
	if err == nil {
		old, err = s.accountOldCopy(id)
	}
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"problems": problems, "servers": servers, "dnssec": dnssec, "oldCopy": old})
}

// startAccountTransfer: POST /api/accounts/{id}/transfer {nodeId, moveDns}.
func (s *Server) startAccountTransfer(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid account")
		return
	}
	var body struct {
		NodeID  int64 `json:"nodeId"`
		MoveDNS bool  `json:"moveDns"`
	}
	if !decode(w, r, &body) {
		return
	}
	problems, dnssec, err := s.transferAccountProblems(id)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, 404, "not_found", "Account not found")
		return
	}
	var target *transferTarget
	if err == nil {
		var servers []transferTarget
		servers, err = s.transferTargets(id)
		for i := range servers {
			if servers[i].ID == body.NodeID {
				target = &servers[i]
				problems = append(problems, target.Problems...)
			}
		}
	}
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	if target == nil {
		writeError(w, 400, "invalid_node", "Select another server")
		return
	}
	if body.MoveDNS && dnssec {
		problems = append(problems, "One of its DNS zones is signed (DNSSEC): turn that off first, or leave the zones where they are")
	}
	if len(problems) > 0 {
		writeError(w, 409, "not_possible", strings.Join(problems, ". "))
		return
	}
	// An account from before the server's address was known has 127.0.0.1; its DNS records have the real one.
	var from, node string
	var local bool
	if err := s.Store.DB.QueryRow("SELECT a.ip_address,n.address,n.is_local FROM accounts a JOIN nodes n ON n.id=a.node_id WHERE a.id=?", id).Scan(&from, &node, &local); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	if worker.PublicAddress(from) == "" {
		if from = node; local {
			from = s.serverIP()
		}
	}
	// The transfer, the account's state and the job, or none of them.
	jobID, err := func() (int64, error) {
		tx, err := s.Store.DB.Begin()
		if err != nil {
			return 0, err
		}
		defer tx.Rollback()
		res, err := tx.Exec("UPDATE accounts SET status='transferring',updated_at=UTC_TIMESTAMP(3) WHERE id=? AND status='active' AND node_id<>?", id, target.ID)
		if err != nil {
			return 0, err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return 0, sql.ErrNoRows
		}
		res, err = tx.Exec(`INSERT INTO account_transfers(account_id,from_node,to_node,username,home_dir,from_ip,to_ip,engine,move_dns) SELECT id,node_id,?,username,home_dir,?,?,?,? FROM accounts WHERE id=?`,
			target.ID, from, target.Address, s.defaultEngine(target.ID), body.MoveDNS, id)
		if err != nil {
			return 0, err
		}
		transfer, _ := res.LastInsertId()
		res, err = tx.Exec("INSERT INTO jobs(type,status,payload) VALUES ('account.transfer','queued',JSON_OBJECT('accountId',?,'transferId',?))", id, transfer)
		if err != nil {
			return 0, err
		}
		job, _ := res.LastInsertId()
		return job, tx.Commit()
	}()
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, 409, "conflict", "The account's state changed: try again")
		return
	}
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "account.transfer", "account", security.Itoa(id), map[string]any{"to": target.Name, "moveDns": body.MoveDNS, "ip": clientIP(r)})
	writeJSON(w, 202, map[string]any{"jobId": jobID, "status": "queued"})
}

// deleteOldCopy: DELETE /api/accounts/{id}/transfer. The account itself is on another server.
// ?forget=1 only drops the panel's note of the copy: for a server that is gone for good, which would
// else keep the account from being moved or deleted.
func (s *Server) deleteOldCopy(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid account")
		return
	}
	old, err := s.accountOldCopy(id)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	if old == nil {
		writeError(w, 404, "not_found", "This account has no old copy")
		return
	}
	if r.URL.Query().Get("forget") == "1" {
		if !old.Away {
			writeError(w, 409, "conflict", "The server "+old.Server+" answers: delete the old copy there")
			return
		}
		if _, err := s.Store.DB.Exec("UPDATE account_transfers SET status='forgotten' WHERE account_id=? AND status='moved'", id); err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		// Zones that stayed on that server: the account's own answers for them now.
		res, err := s.Store.DB.Exec("UPDATE dns_zones z JOIN accounts a ON a.id=z.account_id SET z.node_id=a.node_id,z.status='pending' WHERE a.id=? AND z.node_id=?", id, old.node)
		if err == nil {
			if n, _ := res.RowsAffected(); n > 0 {
				_, err = s.Store.DB.Exec("INSERT INTO jobs(type,status,payload) SELECT 'dns.apply','queued',JSON_OBJECT('zoneId',id) FROM dns_zones WHERE account_id=?", id)
			}
		}
		if err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "account.transfer.forget", "account", security.Itoa(id), map[string]any{"server": old.Server, "ip": clientIP(r)})
		writeJSON(w, 200, map[string]any{"status": "forgotten"})
		return
	}
	jobID := s.queueJob("account.transfer.clean", map[string]any{"accountId": id})
	if jobID == 0 {
		writeError(w, 500, "internal_error", "Could not queue the job")
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "account.transfer.clean", "account", security.Itoa(id), map[string]any{"server": old.Server, "ip": clientIP(r)})
	writeJSON(w, 202, map[string]any{"jobId": jobID, "status": "queued"})
}
