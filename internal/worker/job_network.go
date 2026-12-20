// The steps of a move to new addresses (docs/IP_ADDRESSES.md): lower the TTLs, change every place
// that names an old address (ip_move.go), put it all back, finish.

package worker

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// ipMoveTTL is the TTL records get before a move: other servers then ask again within 5 minutes.
const ipMoveTTL = 300

// ipMove is one move while a step of it runs.
type ipMove struct {
	*Worker
	job   *job
	id    int64
	pairs []IPPair
	local string // endpoint of this server's agent
	done  int
	notes []string
	wait  *time.Time // until then other servers may still use the old values
}

// jobNetworkMove runs one step. It stays on the job loop, not beside it: a zone or account job
// in between could write the old address again.
func (w *Worker) jobNetworkMove(j *job) {
	m := &ipMove{Worker: w, job: j, id: j.payload.MoveID}
	var raw []byte
	err := w.Store.DB.QueryRow("SELECT pairs FROM ip_moves WHERE id=?", m.id).Scan(&raw)
	if err == nil {
		err = json.Unmarshal(raw, &m.pairs)
	}
	if err == nil {
		m.pairs, err = CheckIPPairs(m.pairs)
	}
	if err == nil {
		err = w.Store.DB.QueryRow("SELECT endpoint FROM nodes WHERE is_local=1 ORDER BY id LIMIT 1").Scan(&m.local)
	}
	status := ""
	if err == nil {
		switch j.payload.Action {
		case "ttl":
			status, err = "open", m.lowerTTL()
		case "apply":
			status, err = "applied", m.apply()
		case "undo":
			status, err = "undone", m.undo("")
		case "finish":
			status, err = "finished", m.finish()
		default:
			err = errors.New("unknown step")
		}
	}
	message := strings.Join(m.notes, "\n")
	if err != nil {
		status = "failed"
		message = strings.TrimSpace(fmt.Sprintf("%v\nDone before that: %d changes, which are kept. Repair the cause and start the step again, or undo the move.\n%s", err, m.done, message))
	}
	if _, dberr := w.Store.DB.Exec("UPDATE ip_moves SET status=?,message=?,wait_until=COALESCE(?,wait_until) WHERE id=?", status, message, m.wait, m.id); err == nil {
		err = dberr
	}
	_ = w.Store.Audit(0, "system", "server.ip.move."+j.payload.Action+".done", "ip_move", fmt.Sprint(m.id), map[string]any{"status": status, "changes": m.done})
	if err != nil {
		j.fail(err.Error())
		return
	}
	j.done()
}

// releaseIPMoves frees a move whose job ended without saying so (a panel restart, a crash).
func (w *Worker) releaseIPMoves() {
	_, _ = w.Store.DB.Exec(`UPDATE ip_moves SET status='failed',message='The step was interrupted. What it changed is recorded: start it again, or undo the move.'
		WHERE status='running' AND NOT EXISTS (SELECT 1 FROM jobs j WHERE j.id=ip_moves.job_id AND j.status IN ('queued','running'))`)
}

// plan reads what still names an old address, and where the server's own connections leave from.
func (m *ipMove) plan() (*IPMovePlan, []string, error) {
	result, err := m.Agent.Call(m.local, "network.move", map[string]any{"action": "status"})
	if err != nil {
		return nil, nil, err
	}
	list, _ := result["sources"].([]any)
	sources := []string{}
	for _, v := range list {
		sources = append(sources, fmt.Sprint(v))
	}
	plan, err := LoadIPMovePlan(m.Store.DB, m.pairs, sources)
	return plan, sources, err
}

func (m *ipMove) waitFor(ttl int) {
	t := time.Now().UTC().Add(time.Duration(ttl) * time.Second)
	m.wait = &t
}

func (m *ipMove) lowerTTL() error {
	plan, _, err := m.plan()
	if err != nil {
		return err
	}
	list, longest := []IPMoveChange{}, 0
	for _, c := range plan.Changes {
		if c.Kind == "record" && c.ttl > ipMoveTTL {
			longest = max(longest, c.ttl)
			c.Kind, c.Old, c.New = "ttl", fmt.Sprint(c.ttl), fmt.Sprint(ipMoveTTL)
			list = append(list, c)
		}
	}
	if longest > 0 {
		m.waitFor(longest)
	}
	return m.run(list)
}

func (m *ipMove) apply() error {
	// Again while something is left: an account or a record can be made while the move runs.
	for pass := 0; ; pass++ {
		plan, _, err := m.plan()
		if err != nil {
			return err
		}
		if len(plan.Changes) == 0 {
			break
		}
		if pass == 4 {
			return fmt.Errorf("%d places still name an old address", len(plan.Changes))
		}
		if pass == 0 {
			m.waitFor(plan.MaxTTL)
		}
		if err := m.run(plan.Changes); err != nil {
			return err
		}
	}
	// /etc/hosts and OTONO_PUBLIC_URL, on this server only.
	result, err := m.Agent.Call(m.local, "network.move", map[string]any{"action": "files", "pairs": m.pairs})
	if err != nil {
		return err
	}
	list, _ := result["changes"].([]any)
	for _, v := range list {
		c, _ := v.(map[string]any)
		label := "/etc/hosts"
		if c["kind"] == "env" {
			label = "The panel's own address (OTONO_PUBLIC_URL)"
			m.notes = append(m.notes, "The panel's own address changed in /etc/otono/v3.env. Links in its e-mails use it after the next restart of the panel.")
		}
		if _, err := m.Store.DB.Exec("INSERT INTO ip_move_changes(move_id,kind,ref,label,old_value,new_value) VALUES (?,?,?,?,?,?)", m.id, c["kind"], c["kind"], label, c["old"], c["new"]); err != nil {
			return err
		}
		m.done++
	}
	m.queueSenderIPs(false)
	return m.publishPending()
}

// finish ends the time between: SPF records lose the old addresses that mail no longer leaves
// from, and the TTLs go back.
func (m *ipMove) finish() error {
	plan, sources, err := m.plan()
	if err != nil {
		return err
	}
	if err := m.run(slices.DeleteFunc(plan.Changes, func(c IPMoveChange) bool { return c.Kind != "record" || !strings.HasSuffix(c.Label, " TXT") })); err != nil {
		return err
	}
	for _, p := range m.pairs {
		if slices.Contains(sources, p.From) {
			m.notes = append(m.notes, "Mail still leaves from "+p.From+", so SPF records keep it. Take it out of them when that has changed.")
		}
	}
	return m.undo("ttl")
}

// run carries out changes in their order: the records of a zone together, all others one by one.
func (m *ipMove) run(changes []IPMoveChange) error {
	return m.each(changes, make([]int64, len(changes)))
}

// each changes every value from Old to New. recorded holds, per change, 0 for a new one or the id
// of the recorded change it puts back.
func (m *ipMove) each(changes []IPMoveChange, recorded []int64) error {
	for i := 0; i < len(changes); {
		n := i + 1
		for changes[i].ZoneID != 0 && n < len(changes) && changes[n].ZoneID == changes[i].ZoneID {
			n++
		}
		var err error
		if changes[i].ZoneID != 0 {
			err = m.zone(changes[i:n], recorded[i:n])
		} else {
			err = m.single(changes[i], recorded[i])
		}
		if err != nil {
			return err
		}
		i = n
		m.job.log.agentLines(nil, 99*i/len(changes))
	}
	return nil
}

var ipMoveSQL = map[string]string{
	"account":     "UPDATE accounts SET ip_address=? WHERE id=? AND ip_address=?",
	"reseller_ip": "UPDATE reseller_ips SET ip_address=? WHERE id=? AND ip_address=?",
	"setting":     "UPDATE settings SET setting_value=? WHERE setting_key=? AND setting_value=?",
	"record":      "UPDATE dns_records SET content=? WHERE id=? AND content=?",
	"ttl":         "UPDATE dns_records SET ttl=? WHERE id=? AND ttl=?",
}

// flip changes one value, only when it still is Old, and writes that down in the same transaction.
func (m *ipMove) flip(tx *sql.Tx, c IPMoveChange, recorded int64) (bool, error) {
	var res sql.Result
	var err error
	if c.Kind == "reserved_ip" { // its address is its key
		res, err = tx.Exec("UPDATE reserved_ips SET address=? WHERE address=?", c.New, c.Old)
	} else if query, ok := ipMoveSQL[c.Kind]; ok {
		res, err = tx.Exec(query, c.New, c.Ref, c.Old)
	} else {
		err = errors.New("unknown kind of change " + c.Kind)
	}
	if err != nil {
		return false, fmt.Errorf("%s: %w", c.Label, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	if recorded != 0 {
		undone := 1
		if n == 0 {
			undone = 2
			m.notes = append(m.notes, strings.TrimSpace(fmt.Sprintf("Left as it is, because it was changed or deleted after the move: %s %s", c.Zone, c.Label)))
		}
		_, err = tx.Exec("UPDATE ip_move_changes SET undone=? WHERE id=?", undone, recorded)
	} else if n > 0 {
		_, err = tx.Exec("INSERT INTO ip_move_changes(move_id,kind,ref,zone_id,label,old_value,new_value) VALUES (?,?,?,?,?,?,?)", m.id, c.Kind, c.Ref, c.ZoneID, c.Label, c.Old, c.New)
	}
	return n > 0, err
}

func (m *ipMove) single(c IPMoveChange, recorded int64) error {
	if c.Kind == "account" {
		// The account's record on its server. One that was never set up gets it from the database.
		var endpoint, username, status string
		err := m.Store.DB.QueryRow("SELECT n.endpoint,a.username,a.status FROM accounts a JOIN nodes n ON n.id=a.node_id WHERE a.id=? AND a.ip_address=?", c.Ref, c.Old).Scan(&endpoint, &username, &status)
		if err == nil && status != "pending" && status != "failed" && status != "terminated" {
			_, err = m.Agent.Call(endpoint, "network.move", map[string]any{"action": "layout", "username": username, "ipAddress": c.New})
		}
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("account %s: %w", c.Label, err)
		}
	}
	tx, err := m.Store.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	changed, err := m.flip(tx, c, recorded)
	if err == nil {
		err = tx.Commit()
	}
	if err == nil && changed {
		m.done++
	}
	return err
}

// zone changes the records of one zone and publishes it. When the server refuses the zone, its
// records go back, so the panel and named keep saying the same.
func (m *ipMove) zone(changes []IPMoveChange, recorded []int64) error {
	zoneID, notes := changes[0].ZoneID, len(m.notes)
	write := func(use func(*sql.Tx) (bool, error)) error {
		tx, err := m.Store.DB.Begin()
		if err != nil {
			return err
		}
		defer tx.Rollback()
		changed, err := use(tx)
		if err == nil && changed {
			_, err = tx.Exec("UPDATE dns_zones SET serial=serial+1,status='pending' WHERE id=?", zoneID)
		}
		if err != nil {
			return err
		}
		return tx.Commit()
	}
	var before int64
	if err := m.Store.DB.QueryRow("SELECT COALESCE(MAX(id),0) FROM ip_move_changes").Scan(&before); err != nil {
		return err
	}
	flipped := []int{}
	if err := write(func(tx *sql.Tx) (bool, error) {
		for i, c := range changes {
			changed, err := m.flip(tx, c, recorded[i])
			if err != nil {
				return false, err
			}
			if changed {
				flipped = append(flipped, i)
			}
		}
		return len(flipped) > 0, nil
	}); err != nil {
		return err
	}
	if len(flipped) == 0 {
		return nil
	}
	m.job.log.step("zone %s: %d records", changes[0].Zone, len(flipped))
	err := m.publishZone(zoneID)
	if err == nil || errors.Is(err, sql.ErrNoRows) { // no row: the zone was deleted meanwhile
		m.done += len(flipped)
		return nil
	}
	m.notes = m.notes[:notes]
	back := write(func(tx *sql.Tx) (bool, error) {
		for _, i := range slices.Backward(flipped) { // a record can be in the list twice
			c := changes[i]
			if _, err := tx.Exec(ipMoveSQL[c.Kind], c.Old, c.Ref, c.New); err != nil {
				return false, err
			}
		}
		for _, id := range recorded {
			if _, err := tx.Exec("UPDATE ip_move_changes SET undone=0 WHERE id=?", id); err != nil {
				return false, err
			}
		}
		_, err := tx.Exec("DELETE FROM ip_move_changes WHERE move_id=? AND zone_id=? AND id>?", m.id, zoneID, before)
		return true, err
	})
	if back != nil {
		return fmt.Errorf("DNS zone %s: %w, and its records could not be put back: %v", changes[0].Zone, err, back)
	}
	_ = m.publishZone(zoneID) // named may have the new file already when only the reload failed
	return fmt.Errorf("DNS zone %s: %w (its records are as before)", changes[0].Zone, err)
}

// publishPending publishes zones of this move that were changed but not sent: a step that was cut
// off between the two.
func (m *ipMove) publishPending() error {
	ids := []int64{}
	if err := eachRow(m.Store.DB, "SELECT DISTINCT z.id FROM dns_zones z JOIN ip_move_changes c ON c.zone_id=z.id WHERE c.move_id=? AND z.status='pending'", func(rows *sql.Rows) error {
		var id int64
		err := rows.Scan(&id)
		ids = append(ids, id)
		return err
	}, m.id); err != nil {
		return err
	}
	for _, id := range ids {
		if err := m.publishZone(id); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
	}
	return nil
}

// undo puts back what the move changed. kind limits it to one kind of change.
func (m *ipMove) undo(kind string) error {
	list, ids, inFiles := []IPMoveChange{}, []int64{}, false
	// By zone, so that each zone is written once; in it the newest change first, as a record can
	// have changed twice. Accounts and settings (zone 0) come last.
	if err := eachRow(m.Store.DB, `SELECT c.id,c.kind,c.ref,c.zone_id,COALESCE(z.domain,''),c.label,c.old_value,c.new_value FROM ip_move_changes c LEFT JOIN dns_zones z ON z.id=c.zone_id
		WHERE c.move_id=? AND c.undone=0 AND (?='' OR c.kind=?) ORDER BY c.zone_id DESC,c.id DESC`, func(rows *sql.Rows) error {
		var c IPMoveChange
		var id int64
		// Backwards: what was new is the value now.
		if err := rows.Scan(&id, &c.Kind, &c.Ref, &c.ZoneID, &c.Zone, &c.Label, &c.New, &c.Old); err != nil {
			return err
		}
		if c.Kind == "hosts" || c.Kind == "env" {
			inFiles = true
			return nil
		}
		list, ids = append(list, c), append(ids, id)
		return nil
	}, m.id, kind, kind); err != nil {
		return err
	}
	if err := m.each(list, ids); err != nil {
		return err
	}
	if inFiles {
		back := []IPPair{}
		for _, p := range m.pairs {
			back = append(back, IPPair{p.To, p.From})
		}
		if _, err := m.Agent.Call(m.local, "network.move", map[string]any{"action": "files", "pairs": back}); err != nil {
			return err
		}
		if _, err := m.Store.DB.Exec("UPDATE ip_move_changes SET undone=1 WHERE move_id=? AND kind IN ('hosts','env') AND undone=0", m.id); err != nil {
			return err
		}
	}
	if kind == "" {
		m.queueSenderIPs(false)
	}
	return m.publishPending()
}
