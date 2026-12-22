package main

import (
	"context"
	"database/sql"
	"time"

	"otonopanel/v3/internal/agent"
)

// nodeMisses is how many minutes in a row a server must stay silent before it is shown as
// offline: one lost answer (a restart of its agent, a short network break) is not an outage.
const nodeMisses = 3

// watchNodes asks every other server's agent each minute whether it answers and keeps
// nodes.status and last_seen_at current, so the Servers page shows what is true now and not
// what the last press of Test found.
func watchNodes(ctx context.Context, db *sql.DB) {
	misses := map[int64]int{}
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			checkNodes(db, agent.Client{}.Call, misses)
		}
	}
}

func checkNodes(db *sql.DB, call func(endpoint, op string, payload map[string]any) (map[string]any, error), misses map[int64]int) {
	// A command nobody ran: the placeholder row goes a day after its hour ended. A server
	// that joined has a host name and stays.
	_, _ = db.Exec("DELETE FROM nodes WHERE status='joining' AND hostname='' AND is_local=0 AND join_expires_at < DATE_SUB(UTC_TIMESTAMP(3), INTERVAL 1 DAY)")
	rows, err := db.Query("SELECT id,endpoint FROM nodes WHERE is_local=0 AND status<>'joining' AND endpoint LIKE 'tls://%'")
	if err != nil {
		return
	}
	type node struct {
		id       int64
		endpoint string
	}
	var nodes []node
	for rows.Next() {
		var n node
		if rows.Scan(&n.id, &n.endpoint) == nil {
			nodes = append(nodes, n)
		}
	}
	rows.Close()
	for _, n := range nodes {
		if _, err := call(n.endpoint, "node.ping", map[string]any{}); err == nil {
			delete(misses, n.id)
			_, _ = db.Exec("UPDATE nodes SET status='online', last_seen_at=UTC_TIMESTAMP(3) WHERE id=? AND status<>'joining'", n.id)
			continue
		}
		if misses[n.id]++; misses[n.id] >= nodeMisses {
			_, _ = db.Exec("UPDATE nodes SET status='offline' WHERE id=? AND status<>'joining'", n.id)
		}
	}
}
