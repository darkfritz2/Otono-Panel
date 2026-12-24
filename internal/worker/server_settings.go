// A server's own value of a setting for every server, and what each server did with the last
// one (docs/REMOTE_NODES.md, "Settings of every server"). The common value is in node_settings
// (every_server.go); node_setting_servers holds one row per server and setting.

package worker

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"time"

	"otonopanel/v3/internal/agent"
	"otonopanel/v3/internal/security"
	"otonopanel/v3/internal/store"
)

// ErrAllOwn: a common value that no server would take.
var ErrAllOwn = errors.New("every server has its own value of this setting: let one follow the common setting first (Servers page)")

// ownSetting is a server's own value of a setting; ok is false when it follows the common one.
func ownSetting(st *store.Store, nodeID int64, name string) (op string, payload map[string]any, saved time.Time, ok bool, err error) {
	var sealed string
	err = st.DB.QueryRow("SELECT op,payload,saved_at FROM node_setting_servers WHERE node_id=? AND name=? AND payload<>''", nodeID, name).Scan(&op, &sealed, &saved)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil, saved, false, nil
	}
	if err != nil {
		return "", nil, saved, false, err
	}
	raw, err := security.OpenNodeKey(sealed)
	if err != nil {
		return "", nil, saved, true, err
	}
	return op, payload, saved, true, json.Unmarshal([]byte(raw), &payload)
}

// HasOwn reports whether a server has its own value of a setting. A failed read counts as yes:
// a common value must not overwrite what the panel cannot tell apart.
func HasOwn(st *store.Store, nodeID int64, name string) bool {
	_, _, _, own, err := ownSetting(st, nodeID, name)
	return own || err != nil
}

// OwnValue is a server's own value of a setting; ok is false when it follows the common one.
func OwnValue(st *store.Store, nodeID int64, name string) (payload map[string]any, ok bool, err error) {
	_, payload, _, ok, err = ownSetting(st, nodeID, name)
	return payload, ok, err
}

// applySetting is the save of a setting in a job, and reports whether the job may go on. Without
// a nodeId in the job it is the common value, which the other servers get too; with one it is
// that server's own.
func (w *Worker) applySetting(j *job, name, op string, call map[string]any) bool {
	if j.payload.NodeID != 0 {
		nodes, err := settingsNodes(w.Store, "id=? AND status<>'joining'", j.payload.NodeID)
		if err == nil && (len(nodes) == 0 || !nodes[0].takes(op, call)) {
			err = errors.New("this server is not in the panel any more, or does not have what this setting is about")
		}
		if err == nil {
			_, err = w.Agent.Call(nodes[0].endpoint, op, call)
		}
		if err == nil {
			err = SaveOwn(w.Store, j.payload.NodeID, name, op, call)
		}
		if err != nil {
			j.fail(err.Error())
		}
		return err == nil
	}
	_, endpoint, err := SettingServer(w.Store, name, op, call)
	if err == nil {
		_, err = w.Agent.Call(endpoint, op, call)
	}
	if err != nil {
		j.fail(err.Error())
		return false
	}
	w.toOtherServers(j, name, op, call)
	return true
}

// SettingServer is the server that shows the common value of a setting and takes a change first:
// the one of store.SettingEndpoint, or the next one without a value of its own. NGINX settings
// need a server that runs NGINX, PHP settings one with that version. With ErrAllOwn it still names the first one, for reading.
func SettingServer(st *store.Store, name, op string, payload map[string]any) (id int64, endpoint string, err error) {
	where := "status<>'joining' AND role<>'dns' AND replaced_by IS NULL"
	if store.NeedsHosting(op, payload) && st.PanelOnly() {
		where += " AND is_local=0"
	}
	rows, err := st.DB.Query("SELECT id,endpoint,web_stack,php_runtimes,is_local FROM nodes WHERE " + where + " ORDER BY is_local DESC,id")
	if err != nil {
		return 0, "", err
	}
	var servers []settingsNode
	for rows.Next() {
		var s settingsNode
		if err := rows.Scan(&s.id, &s.endpoint, &s.stack, &s.phpList, &s.local); err != nil {
			rows.Close()
			return 0, "", err
		}
		servers = append(servers, s)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, "", err
	}
	if len(servers) == 0 {
		return 0, "", store.ErrNoHosting
	}
	var first settingsNode
	for _, s := range servers {
		if s.local {
			s.stack, _ = st.Setting("web.stack", "").(string)
		}
		if op == "nginx.settings" && s.stack != "nginx_apache" || !s.takes(op, payload) {
			continue
		}
		if first.id == 0 {
			first = s
		}
		if !HasOwn(st, s.id, name) {
			return s.id, s.endpoint, nil
		}
	}
	if first.id == 0 {
		if op == "nginx.settings" {
			return 0, "", ErrNoNginx
		}
		return 0, "", ErrNoPHP
	}
	return first.id, first.endpoint, ErrAllOwn
}

// ErrNoNginx: no server runs the NGINX + Apache web stack.
var ErrNoNginx = errors.New("NGINX settings need a server with the NGINX + Apache web stack")

// ErrNoPHP: no server for accounts has this PHP version.
var ErrNoPHP = errors.New("no server for accounts has this PHP version: install it on the PHP versions page")

// SaveOwn keeps a value for one server only. The server has just taken it.
func SaveOwn(st *store.Store, nodeID int64, name, op string, payload map[string]any) error {
	payload = maps.Clone(payload)
	// What the save left out means "as it was": the server's own earlier value, or the common one.
	_, earlier, _, own, err := ownSetting(st, nodeID, name)
	if err != nil {
		return err
	}
	if !own {
		_, earlier, _ = loadSetting(st, name)
	}
	fillOmitted(op, payload, earlier)
	raw, err := sealSetting(op, payload)
	if err != nil {
		return err
	}
	_, err = st.DB.Exec(`INSERT INTO node_setting_servers(node_id,name,op,payload,saved_at,applied_at) VALUES (?,?,?,?,UTC_TIMESTAMP(3),UTC_TIMESTAMP(3))
		ON DUPLICATE KEY UPDATE op=VALUES(op),payload=VALUES(payload),saved_at=VALUES(saved_at),applied_at=VALUES(applied_at),error=''`, nodeID, name, op, raw)
	return err
}

// FollowCommon removes a server's own value and sends it the common one. kept is false when no
// common value was ever saved: the server then stays as it is.
func FollowCommon(st *store.Store, a agent.Client, nodeID int64, name string) (kept bool, err error) {
	res, err := st.DB.Exec("UPDATE node_setting_servers SET payload='',saved_at=NULL,applied_at=NULL WHERE node_id=? AND name=? AND payload<>''", nodeID, name)
	if err != nil {
		return false, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return false, sql.ErrNoRows
	}
	var n int
	if err := st.DB.QueryRow("SELECT COUNT(*) FROM node_settings WHERE name=?", name).Scan(&n); err != nil {
		return false, err
	}
	if n == 0 {
		return false, nil
	}
	nodes, err := settingsNodes(st, "id=?", nodeID)
	if err != nil {
		return true, err
	}
	if len(nodes) == 0 {
		return true, errors.New("this server is not in the panel any more")
	}
	return true, sendKept(st, a, nodes[0], name)
}

// sendKept sends a server the value it should have: its own, or the common one. A value saved
// while the call ran may have reached the server first, so that one is sent once more.
func sendKept(st *store.Store, a agent.Client, n settingsNode, name string) error {
	op, payload, saved, own, err := keptFor(st, n.id, name)
	for range 3 {
		if err == nil {
			if !n.takes(op, payload) {
				return nil
			}
			_, err = a.Call(n.endpoint, op, payload)
		}
		noteSetting(st, n.id, name, op, saved, err)
		newOp, newPayload, newSaved, newOwn, newErr := keptFor(st, n.id, name)
		if err != nil || newErr != nil || newOwn == own && newSaved.Equal(saved) {
			break
		}
		op, payload, saved, own = newOp, newPayload, newSaved, newOwn
	}
	return err
}

// keptFor is the value a server should have, and when it was saved.
func keptFor(st *store.Store, nodeID int64, name string) (op string, payload map[string]any, saved time.Time, own bool, err error) {
	op, payload, saved, own, err = ownSetting(st, nodeID, name)
	if err == nil && !own {
		if op, payload, err = loadSetting(st, name); err == nil {
			saved, err = savedAt(st, name)
		}
	}
	return op, payload, saved, own, err
}

func savedAt(st *store.Store, name string) (saved time.Time, err error) {
	err = st.DB.QueryRow("SELECT updated_at FROM node_settings WHERE name=?", name).Scan(&saved)
	return saved, err
}

// noteSetting records what a server answered to a value. saved is when that value was saved: a
// newer one, saved while this call ran, still shows as waiting.
func noteSetting(st *store.Store, nodeID int64, name, op string, saved time.Time, answer error) {
	problem, applied := "", any(saved)
	if answer != nil {
		problem, applied = fmt.Sprintf("%.400s", answer.Error()), nil
	}
	_, err := st.DB.Exec(`INSERT INTO node_setting_servers(node_id,name,op,applied_at,error) VALUES (?,?,?,?,?)
		ON DUPLICATE KEY UPDATE applied_at=COALESCE(VALUES(applied_at),applied_at),error=VALUES(error)`, nodeID, name, op, applied, problem)
	if err != nil {
		log.Printf("state of the setting %s on server %d: %v", name, nodeID, err)
	}
}

// NoteFirst records that a server took the common value saved last: it was asked before the
// others, by the caller.
func NoteFirst(st *store.Store, nodeID int64, name, op string) {
	if saved, err := savedAt(st, name); err == nil {
		noteSetting(st, nodeID, name, op, saved, nil)
	}
}

// ServerSetting is what the Servers page shows of one setting on one server.
type ServerSetting struct {
	NodeID int64  `json:"nodeId"`
	Server string `json:"server"`
	Name   string `json:"name"`
	Own    bool   `json:"own"`
	State  string `json:"state"` // applied, waiting or failed
	Error  string `json:"error,omitempty"`
}

// ServerSettings lists every saved setting on every server that takes it.
func ServerSettings(st *store.Store) ([]ServerSetting, error) {
	nodes, err := settingsNodes(st, "status<>'joining'")
	if err != nil {
		return nil, err
	}
	panelOnly := st.PanelOnly()
	list := []ServerSetting{}
	for _, n := range nodes {
		rows, err := st.DB.Query(`SELECT k.name,k.op,COALESCE(o.payload,'')<>'',COALESCE(o.error,''),
			o.applied_at IS NOT NULL AND o.applied_at>=IF(o.payload<>'',o.saved_at,c.updated_at),COALESCE(c.payload,'')
			FROM (SELECT name,op FROM node_settings UNION SELECT name,op FROM node_setting_servers WHERE node_id=? AND payload<>'') k
			LEFT JOIN node_settings c ON c.name=k.name
			LEFT JOIN node_setting_servers o ON o.name=k.name AND o.node_id=? ORDER BY k.name`, n.id, n.id)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			s := ServerSetting{NodeID: n.id, Server: n.name, State: "waiting"}
			var op, sealed string
			var applied sql.NullBool
			if err := rows.Scan(&s.Name, &op, &s.Own, &s.Error, &applied, &sealed); err != nil {
				rows.Close()
				return nil, err
			}
			if !s.Own {
				if n.local {
					continue // it took the common value first, or the save failed as a whole
				}
				var payload map[string]any
				if raw, err := security.OpenNodeKey(sealed); err == nil {
					_ = json.Unmarshal([]byte(raw), &payload)
				}
				if !n.takes(op, payload) {
					continue
				}
			}
			if n.local && panelOnly && store.NeedsHosting(op, nil) {
				continue
			}
			if s.Error != "" {
				s.State = "failed"
			} else if applied.Bool {
				s.State = "applied"
			}
			list = append(list, s)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	return list, nil
}
