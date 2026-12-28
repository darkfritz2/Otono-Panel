// The drift check: what the panel stores against what the server has.

package worker

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// queueDriftCheck queues drift.check every 6 hours (none queued or running meanwhile).
func (w *Worker) queueDriftCheck() {
	_, _ = w.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) SELECT 'drift.check','queued','{}' FROM DUAL
		WHERE NOT EXISTS (SELECT 1 FROM jobs WHERE type='drift.check' AND (status IN ('queued','running') OR created_at > UTC_TIMESTAMP(3) - INTERVAL 6 HOUR))`)
}

// checkDrift compares what each node has (agent drift.facts) with the database: accounts,
// sites, DNS zones and mail domains that one side has and the other does not. Report only:
// nothing is repaired, because either side may be the right one.
func (w *Worker) checkDrift() (map[string]any, error) {
	rows, err := w.Store.DB.Query("SELECT id,name,endpoint FROM nodes WHERE status<>'joining' AND role<>'dns' AND replaced_by IS NULL")
	if err != nil {
		return nil, err
	}
	type node struct {
		id             int64
		name, endpoint string
	}
	var nodes []node
	for rows.Next() {
		var n node
		if rows.Scan(&n.id, &n.name, &n.endpoint) == nil {
			nodes = append(nodes, n)
		}
	}
	rows.Close()
	set := func(query string, args ...any) map[string]bool {
		out := map[string]bool{}
		r, err := w.Store.DB.Query(query, args...)
		if err != nil {
			return out
		}
		defer r.Close()
		for r.Next() {
			var v string
			if r.Scan(&v) == nil {
				out[strings.ToLower(v)] = true
			}
		}
		return out
	}
	list := func(v any) map[string]bool {
		out := map[string]bool{}
		items, _ := v.([]any)
		for _, item := range items {
			out[strings.ToLower(fmt.Sprint(item))] = true
		}
		return out
	}
	items := []map[string]any{}
	add := func(node, kind, name, problem string) {
		if len(items) < 500 {
			items = append(items, map[string]any{"node": node, "kind": kind, "name": name, "problem": problem})
		}
	}
	compare := func(node, kind string, db, server map[string]bool) {
		for _, name := range sortedKeys(db) {
			if !server[name] {
				add(node, kind, name, "in the panel, missing on the server")
			}
		}
		for _, name := range sortedKeys(server) {
			if !db[name] {
				add(node, kind, name, "on the server, unknown to the panel")
			}
		}
	}
	var failed []string
	for _, n := range nodes {
		facts, err := w.Agent.Call(n.endpoint, "drift.facts", map[string]any{})
		if err != nil {
			failed = append(failed, n.name+": "+err.Error())
			continue
		}
		accounts := set("SELECT username FROM accounts WHERE node_id=? AND status IN ('active','suspended')", n.id) // not one still being made
		compare(n.name, "account", accounts, list(facts["accounts"]))
		users := list(facts["systemUsers"])
		for _, name := range sortedKeys(accounts) {
			if !users[name] {
				add(n.name, "account", name, "no system user")
			}
		}
		if _, ok := facts["sites"]; ok { // absent: the node's stack keeps no Apache vhost files
			compare(n.name, "site", set("SELECT s.domain FROM sites s JOIN accounts a ON a.id=s.account_id WHERE a.node_id=? AND s.status='active' AND a.status='active'", n.id), list(facts["sites"]))
		}
		compare(n.name, "dns zone", set("SELECT domain FROM dns_zones WHERE node_id=? AND status='active'", n.id), list(facts["zones"]))
		compare(n.name, "mail domain", set("SELECT m.domain FROM mail_domains m JOIN accounts a ON a.id=m.account_id WHERE a.node_id=? AND m.status='active' AND a.status='active'", n.id), list(facts["mailDomains"]))
	}
	return map[string]any{"checked": time.Now().UTC().Format(time.RFC3339), "count": len(items), "items": items, "unreachable": failed}, nil
}

// sortedKeys returns the keys of m in order.
func sortedKeys(m map[string]bool) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
