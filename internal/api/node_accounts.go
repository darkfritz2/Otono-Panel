package api

// Which servers take new accounts (docs/REMOTE_NODES.md, "Servers without new accounts").

import (
	"database/sql"
	"errors"
	"net/http"
	"slices"
	"time"

	"otonopanel/v3/internal/store"
	"otonopanel/v3/internal/worker"
)

const noServerOpen = "No server takes new accounts now: add one, or allow them on the Servers page"

func nodeClosed(name string) string {
	return "The server " + name + " takes no new accounts (Servers page): choose another one"
}

// defaultAccountNode is the server and address of a new account when the request names none.
func (s *Server) defaultAccountNode() (id int64, address string, err error) {
	targets, err := s.importTargets()
	if err != nil {
		return 0, "", err
	}
	if len(targets) == 0 {
		return 0, "", errors.New(noServerOpen)
	}
	best := targets[bestTarget(targets)]
	return best.id, best.address, nil
}

// importTarget is a server a new or imported account can go to. used: its accounts, with the
// transfers on their way to it. freeMB and busy (the higher of CPU and memory use in percent, over
// the last hour) are -1 when the server sent no figures in that hour.
type importTarget struct {
	id      int64
	address string // for the account's DNS records
	used    int
	freeMB  float64
	busy    float64
}

// full: the server gets a new account only when every other one is full too.
func (t importTarget) full() bool { return t.freeMB >= 0 && (t.freeMB < 5120 || t.busy >= 90) }

// bestTarget is the server with the fewest accounts for the room it has: free disk space, less the
// part that its CPU or memory is busy. Twice the free space takes twice the accounts. A server without
// figures counts as average; the panel's own server, first in the list, wins a tie.
func bestTarget(targets []importTarget) int {
	room := func(t importTarget) float64 { return max(t.freeMB, 1) * max(1-t.busy/100, 0.05) }
	average, known := 1.0, 0.0
	for _, t := range targets {
		if t.freeMB >= 0 && !t.full() {
			average, known = (average*known+room(t))/(known+1), known+1
		}
	}
	crowd := func(t importTarget) float64 {
		if t.freeMB < 0 {
			return float64(t.used+1) / average
		}
		return float64(t.used+1) / room(t)
	}
	best := 0
	for i, t := range targets {
		b := targets[best]
		if t.full() != b.full() {
			if b.full() {
				best = i
			}
		} else if crowd(t) < crowd(b) {
			best = i
		}
	}
	return best
}

// importTargets are the servers that take new and imported accounts, the panel's own first.
func (s *Server) importTargets() ([]importTarget, error) {
	rows, err := s.Store.DB.Query(`SELECT n.id,n.address,n.is_local,
			(SELECT COUNT(*) FROM accounts a WHERE a.node_id=n.id AND a.status<>'terminated')
			+(SELECT COUNT(*) FROM migrations m WHERE m.node_id=n.id AND m.kind='transfer' AND m.status IN ('queued','running')),
			COALESCE((SELECT l.disk_free_mb FROM metric_samples l WHERE l.id=u.last),-1),COALESCE(u.busy,-1)
		FROM nodes n LEFT JOIN (SELECT node_id,MAX(id) AS last,GREATEST(AVG(cpu_pct),AVG(100*memory_used_mb/GREATEST(memory_total_mb,1))) AS busy
			FROM metric_samples WHERE created_at>DATE_SUB(UTC_TIMESTAMP(3),INTERVAL 1 HOUR) GROUP BY node_id) u ON u.node_id=n.id
		WHERE n.new_accounts=1 AND n.replaced_by IS NULL AND (n.is_local=1 OR n.status='online')
		ORDER BY n.is_local DESC,n.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := []importTarget{}
	for rows.Next() {
		var t importTarget
		var local bool
		if err := rows.Scan(&t.id, &t.address, &local, &t.used, &t.freeMB, &t.busy); err != nil {
			return nil, err
		}
		if t.address = worker.PublicAddress(t.address); local {
			t.address = s.serverIP()
		}
		if t.address != "" {
			list = append(list, t)
		}
	}
	return list, rows.Err()
}

// spreadImports gives count imported accounts a server each: the chosen one, or, without a
// choice, the best one, counting the ones it has just given away. It writes the refusal.
func (s *Server) spreadImports(w http.ResponseWriter, chosen int64, count int) ([]importTarget, bool) {
	targets, err := s.importTargets()
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return nil, false
	}
	if chosen != 0 {
		targets = slices.DeleteFunc(targets, func(t importTarget) bool { return t.id != chosen })
	}
	if len(targets) == 0 {
		s.refuseImport(w, chosen)
		return nil, false
	}
	out := make([]importTarget, count)
	for i := range out {
		best := bestTarget(targets)
		targets[best].used++
		out[i] = targets[best]
	}
	return out, true
}

// refuseImport says why the chosen server, or every server, takes no imported account.
func (s *Server) refuseImport(w http.ResponseWriter, chosen int64) {
	if chosen == 0 {
		writeError(w, 409, "node_closed", noServerOpen)
		return
	}
	var name, status string
	var local, open bool
	if s.Store.DB.QueryRow("SELECT name,status,is_local,new_accounts FROM nodes WHERE id=?", chosen).Scan(&name, &status, &local, &open) != nil {
		writeError(w, 400, "invalid_node", "Select a valid server")
		return
	}
	switch {
	case status == "joining":
		writeError(w, 409, "node_joining", "The server "+name+" has not finished joining the panel yet")
	case !open:
		writeError(w, 409, "node_closed", nodeClosed(name))
	case !local && status != "online":
		writeError(w, 503, "server_offline", name+" does not answer. The panel tries it again every minute.")
	default:
		writeError(w, 409, "not_available", "The panel does not know a public address of the server "+name+": create the account there with its public IP address first, then restore into it")
	}
}

// setNodeAccounts: PUT /api/nodes/{id}/new-accounts {enabled}.
func (s *Server) setNodeAccounts(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid node")
		return
	}
	var body struct{ Enabled *bool }
	if !decode(w, r, &body) {
		return
	}
	if body.Enabled == nil {
		writeError(w, 400, "validation_failed", "enabled is required")
		return
	}
	var name, role, status string
	var local bool
	var by sql.NullInt64
	if err := s.Store.DB.QueryRow("SELECT name,is_local,role,status,replaced_by FROM nodes WHERE id=?", id).Scan(&name, &local, &role, &status, &by); err != nil {
		writeError(w, 404, "not_found", "Node not found")
		return
	}
	if *body.Enabled && local && s.Store.PanelOnly() {
		writeError(w, 409, "no_hosting", "This server was installed for the panel only: it has no mailboxes, DNS or FTP for accounts")
		return
	}
	if *body.Enabled && role == store.DNSRole {
		writeError(w, 409, "no_hosting", "This server only answers DNS: it has no web server, mailboxes or databases for accounts")
		return
	}
	if *body.Enabled && by.Valid {
		if status != "online" {
			writeError(w, 409, "conflict", "The server "+name+" was replaced and does not answer: it can take accounts again once it is online")
			return
		}
		extendWriteDeadline(w, 5*time.Minute)
		if err := s.takeBackServer(id, by.Int64); err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
	} else if _, err := s.Store.DB.Exec("UPDATE nodes SET new_accounts=? WHERE id=?", *body.Enabled, id); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "node.new_accounts", "node", name, map[string]any{"enabled": *body.Enabled})
	writeJSON(w, 200, map[string]any{"ok": true})
}
