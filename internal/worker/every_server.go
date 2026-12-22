// Settings that apply to every server (docs/REMOTE_NODES.md). The panel's own server gets a
// change first; the others follow, and the change is kept for servers that are away or join
// later.

package worker

import (
	"encoding/json"
	"fmt"
	"log"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"otonopanel/v3/internal/agent"
	"otonopanel/v3/internal/phprt"
	"otonopanel/v3/internal/security"
	"otonopanel/v3/internal/store"
)

// everyServerWait is how long a save waits for the other servers; a slower one finishes on
// its own and is named as still working.
var everyServerWait = 25 * time.Second

type settingsNode struct {
	id                             int64
	name, endpoint, stack, phpList string
}

// takes reports whether a server has what a setting is about: a PHP version, or NGINX.
func (n settingsNode) takes(op string, payload map[string]any) bool {
	switch op {
	case "php.configure", "php.extension", "php.fpm.global":
		handler, _ := payload["handler"].(string)
		if handler == "" {
			handler = phprt.FPM
		}
		return slices.Contains(strings.Split(n.phpList, ","), fmt.Sprint(payload["version"])+"/"+handler)
	case "nginx.settings":
		return n.stack == "nginx_apache"
	}
	return true
}

func otherServers(st *store.Store, where string, args ...any) ([]settingsNode, error) {
	rows, err := st.DB.Query("SELECT id,name,endpoint,web_stack,php_runtimes FROM nodes WHERE is_local=0 AND "+where+" ORDER BY id", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var nodes []settingsNode
	for rows.Next() {
		var n settingsNode
		if err := rows.Scan(&n.id, &n.name, &n.endpoint, &n.stack, &n.phpList); err != nil {
			return nil, err
		}
		nodes = append(nodes, n)
	}
	return nodes, rows.Err()
}

// ToOtherServers keeps a setting the panel's own server has just taken and sends it to the
// servers that are online. name says which setting it is: a later save of the same name
// replaces it. It returns what to tell the administrator, one line per server that did not
// take it (nil when all did, or there is only one server).
func ToOtherServers(st *store.Store, a agent.Client, name, op string, payload map[string]any) []string {
	return SendToOthers(st, a, op, KeepSetting(st, name, op, payload))
}

// KeepSetting stores a setting for servers that are away or join later, and returns the
// payload another server needs.
func KeepSetting(st *store.Store, name, op string, payload map[string]any) map[string]any {
	payload = maps.Clone(payload)
	// An empty relay password means "keep the saved one", which another server may not have.
	if password, ok := payload["password"].(string); ok && password == "" {
		if _, earlier, err := loadSetting(st, name); err == nil && earlier["password"] != nil {
			payload["password"] = earlier["password"]
		}
	}
	if err := keepSetting(st, name, op, payload); err != nil {
		log.Printf("setting %s for the other servers: %v", name, err)
	}
	return payload
}

// SendToOthers sends a setting to the servers that are online.
func SendToOthers(st *store.Store, a agent.Client, op string, payload map[string]any) []string {
	nodes, err := otherServers(st, "status='online'")
	if err != nil {
		return []string{"The other servers could not be read: " + err.Error()}
	}
	type answer struct {
		name string
		err  error
	}
	answers := make(chan answer, len(nodes))
	waiting := map[string]bool{}
	for _, n := range nodes {
		if !n.takes(op, payload) {
			continue
		}
		waiting[n.name] = true
		go func() {
			_, err := a.Call(n.endpoint, op, payload)
			if err != nil {
				log.Printf("%s on the server %s: %v", op, n.name, err)
			}
			answers <- answer{n.name, err}
		}()
	}
	var problems []string
	timeout := time.After(everyServerWait)
	for len(waiting) > 0 {
		select {
		case got := <-answers:
			delete(waiting, got.name)
			if got.err != nil {
				problems = append(problems, got.name+": "+got.err.Error())
			}
		case <-timeout:
			for name := range waiting {
				problems = append(problems, name+": still working on it")
			}
			waiting = nil
		}
	}
	slices.Sort(problems)
	return problems
}

// toOtherServers is ToOtherServers for a job: a server that did not take the setting is named
// in the job's log, and gets it again when it comes back.
func (w *Worker) toOtherServers(j *job, name, op string, payload map[string]any) {
	for _, problem := range ToOtherServers(w.Store, w.Agent, name, op, payload) {
		j.log.agentLines([]string{"Not on every server: " + problem}, -1)
	}
}

func keepSetting(st *store.Store, name, op string, payload map[string]any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	_, err = st.DB.Exec(`INSERT INTO node_settings(name,op,payload) VALUES (?,?,?)
		ON DUPLICATE KEY UPDATE op=VALUES(op),payload=VALUES(payload),updated_at=UTC_TIMESTAMP(3)`, name, op, security.SealNodeKey(string(raw)))
	return err
}

func loadSetting(st *store.Store, name string) (op string, payload map[string]any, err error) {
	var sealed string
	if err = st.DB.QueryRow("SELECT op,payload FROM node_settings WHERE name=?", name).Scan(&op, &sealed); err != nil {
		return "", nil, err
	}
	raw, err := security.OpenNodeKey(sealed)
	if err != nil {
		return "", nil, err
	}
	return op, payload, json.Unmarshal([]byte(raw), &payload)
}

// replaying keeps two replays from running on one server at a time.
var replaying sync.Map

// ReplaySettings sends a server every kept setting, oldest first. One it refuses is logged
// and does not stop the others.
func ReplaySettings(st *store.Store, a agent.Client, nodeID int64) {
	if _, busy := replaying.LoadOrStore(nodeID, true); busy {
		return
	}
	defer replaying.Delete(nodeID)
	nodes, err := otherServers(st, "id=?", nodeID)
	if err != nil || len(nodes) == 0 {
		return
	}
	names := []string{}
	rows, err := st.DB.Query("SELECT name FROM node_settings ORDER BY updated_at,name")
	if err != nil {
		log.Printf("settings for the server %s: %v", nodes[0].name, err)
		return
	}
	for rows.Next() {
		var name string
		if rows.Scan(&name) == nil {
			names = append(names, name)
		}
	}
	rows.Close()
	for _, name := range names {
		op, payload, err := loadSetting(st, name)
		if err == nil && nodes[0].takes(op, payload) {
			_, err = a.Call(nodes[0].endpoint, op, payload)
		}
		if err != nil {
			log.Printf("setting %s on the server %s: %v", name, nodes[0].name, err)
		}
	}
}

// StoreNodePHP stores which PHP runtimes a php.stack status names.
func StoreNodePHP(st *store.Store, nodeID int64, status map[string]any) {
	installed, ok := status["installed"].([]any)
	if !ok {
		return
	}
	runtimes := []string{}
	for _, item := range installed {
		m, _ := item.(map[string]any)
		version, _ := m["version"].(string)
		handler, _ := m["handler"].(string)
		if version != "" && handler != "" {
			runtimes = append(runtimes, version+"/"+handler)
		}
	}
	_, _ = st.DB.Exec("UPDATE nodes SET php_runtimes=? WHERE id=?", strings.Join(runtimes, ","), nodeID)
}

// ConfigureNodePHP gives a runtime that is new on a server the php.ini settings the panel
// shows for it.
func ConfigureNodePHP(st *store.Store, a agent.Client, endpoint, version, handler string) error {
	var raw []byte
	if st.DB.QueryRow("SELECT ini FROM php_versions WHERE version=? AND handler=?", version, handler).Scan(&raw) != nil {
		return nil // the panel's own server does not have it: the runtime's defaults
	}
	var ini map[string]any
	if json.Unmarshal(raw, &ini) != nil || len(ini) == 0 {
		return nil
	}
	_, err := a.Call(endpoint, "php.configure", map[string]any{"version": version, "handler": handler, "ini": ini})
	return err
}

// jobNodePHP installs the panel's PHP-FPM versions on a server that has just joined, so that
// an account can be placed there with any version the panel offers.
func (w *Worker) jobNodePHP(j *job) {
	nodes, err := otherServers(w.Store, "id=?", j.payload.NodeID)
	if err != nil || len(nodes) == 0 {
		j.fail("this server is not in the panel any more")
		return
	}
	n := nodes[0]
	w.background(j.finish, func() {
		rows, err := w.Store.DB.Query("SELECT version FROM php_versions WHERE handler='fpm' ORDER BY version")
		if err != nil {
			j.fail(err.Error())
			return
		}
		versions := []string{}
		for rows.Next() {
			var v string
			if rows.Scan(&v) == nil {
				versions = append(versions, v)
			}
		}
		rows.Close()
		status, err := w.Agent.Call(n.endpoint, "php.stack", map[string]any{"action": "status"})
		if err != nil {
			j.fail(err.Error())
			return
		}
		StoreNodePHP(w.Store, n.id, status)
		has := func(version string) bool {
			var list string
			_ = w.Store.DB.QueryRow("SELECT php_runtimes FROM nodes WHERE id=?", n.id).Scan(&list)
			return slices.Contains(strings.Split(list, ","), version+"/"+phprt.FPM)
		}
		remi, _ := status["remi"].(bool)
		var problems []string
		for _, version := range versions {
			if has(version) {
				continue
			}
			if !remi && version != phprt.SystemVersion {
				if _, err := w.Agent.Call(n.endpoint, "php.stack", map[string]any{"action": "enable-remi"}); err != nil {
					problems = append(problems, "Remi repository: "+err.Error())
					break
				}
				remi = true
			}
			if _, err := w.Agent.Call(n.endpoint, "php.stack", map[string]any{"action": "install", "version": version, "handler": phprt.FPM}); err != nil {
				problems = append(problems, "PHP "+version+": "+err.Error())
				continue
			}
			if err := ConfigureNodePHP(w.Store, w.Agent, n.endpoint, version, phprt.FPM); err != nil {
				problems = append(problems, "settings of PHP "+version+": "+err.Error())
			}
		}
		if status, err := w.Agent.Call(n.endpoint, "php.stack", map[string]any{"action": "status"}); err == nil {
			StoreNodePHP(w.Store, n.id, status)
		}
		ReplaySettings(w.Store, w.Agent, n.id)
		if len(problems) > 0 {
			j.fail(strings.Join(problems, "; "))
			return
		}
		j.done()
	})
}
