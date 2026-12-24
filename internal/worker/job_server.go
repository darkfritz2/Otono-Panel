// Jobs on the whole server: PHP, the web stack, updates, the drift check.

package worker

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"otonopanel/v3/internal/notify"
	"otonopanel/v3/internal/phprt"
	"otonopanel/v3/internal/store"
	"otonopanel/v3/internal/updatesched"
)

// jobPHPConfigure writes the server-wide php.ini settings of one PHP version.
func (w *Worker) jobPHPConfigure(j *job) {
	call := map[string]any{"version": j.payload.Version, "handler": j.payload.Handler, "ini": j.payload.INI}
	name := "php.configure:" + j.payload.Version + "/" + j.payload.Handler
	_, endpoint, err := SettingServer(w.Store, name, "php.configure", call)
	if err != nil {
		j.fail(err.Error())
		return
	}
	if _, err := w.Agent.Call(endpoint, "php.configure", call); err != nil {
		j.fail(err.Error())
		return
	}
	w.toOtherServers(j, name, "php.configure", call)
	j.done()
}

// jobPHPExtension turns a PHP extension on or off for the whole server.
func (w *Worker) jobPHPExtension(j *job) {
	call := map[string]any{"version": j.payload.Version, "handler": j.payload.Handler, "extension": j.payload.Extension, "enable": j.payload.Enable}
	name := "php.extension:" + j.payload.Version + "/" + j.payload.Handler + "/" + j.payload.Extension
	_, endpoint, err := SettingServer(w.Store, name, "php.extension", call)
	if err != nil {
		j.fail(err.Error())
		return
	}
	if _, err := w.Agent.Call(endpoint, "php.extension", call); err != nil {
		j.fail(err.Error())
		return
	}
	w.toOtherServers(j, name, "php.extension", call)
	// Sites that load it per pool drop it (now on server-wide) or may load it again (now off).
	_, _ = w.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) SELECT 'site.apply','queued',CONCAT('{"siteId":',site_id,'}') FROM site_php_settings WHERE extensions<>'[]'`)
	j.done()
}

// jobGeoIPUpdate downloads the current GeoIP database.
func (w *Worker) jobGeoIPUpdate(j *job) {
	var endpoint string
	if err := w.Store.ControlEndpoint(&endpoint); err != nil {
		j.fail(err.Error())
		return
	}
	result, err := w.Agent.Call(endpoint, "geoip.update", map[string]any{})
	if err != nil {
		j.fail(err.Error())
		return
	}
	_ = w.Store.SetSetting("geoip.last_update", time.Now().UTC().Format(time.RFC3339))
	if source, ok := result["url"].(string); ok {
		_ = w.Store.SetSetting("geoip.last_source", source)
	}
	// Each server checks mail by country with a copy of its own.
	if problems := SendToOthers(w.Store, w.Agent, "geoip.update", map[string]any{}); len(problems) > 0 {
		j.log.agentLines([]string{"Not on every server: " + strings.Join(problems, "; ")}, -1)
	}
	_ = w.Store.Audit(0, "system", "geoip.updated", "geoip", "database", result)
	j.done()
}

// jobDriftCheck compares the panel with the server and alerts when the differences change.
func (w *Worker) jobDriftCheck(j *job) {
	report, err := w.checkDrift()
	if err != nil {
		j.fail(err.Error())
		return
	}
	// Alert only when the differences change: the same report every 6 hours is noise.
	previous, _ := w.Store.Setting("drift.report", nil).(map[string]any)
	before, _ := json.Marshal(previous["items"])
	after, _ := json.Marshal(report["items"])
	_ = w.Store.SetSetting("drift.report", report)
	if n, _ := report["count"].(int); n > 0 && string(before) != string(after) {
		notify.Admin(w.Store.DB, "drift", fmt.Sprintf("%d differences between the panel and the server", n), "The drift check found differences between the panel database and the server. See Server configuration › Panel and server in step.")
	}
	j.done()
}

// queueStack queues a web stack switch of one server, and then of the next ones.
func queueStack(st *store.Store, stack string, nodeID int64, next []int64, forAll bool) error {
	raw, err := json.Marshal(map[string]any{"stack": stack, "nodeId": nodeID, "nextNodes": next, "forAll": forAll})
	if err == nil {
		_, err = st.DB.Exec("INSERT INTO jobs(type,status,payload) VALUES ('web.stack','queued',?)", string(raw))
	}
	return err
}

// jobWebStack switches the server to another web stack and renders every live site for it.
func (w *Worker) jobWebStack(j *job) {
	// Engines each stack serves; the first is where other engines move.
	stackEngines := map[string][]string{"apache": {"apache"}, "nginx_apache": {"apache", "nginx"}, "openlitespeed": {"openlitespeed"}, "lsws": {"lsws"}}
	engines := stackEngines[j.payload.Stack]
	if engines == nil {
		j.fail("unknown web stack")
		return
	}
	if n := len(j.payload.NextNodes); n > 0 {
		j.log.agentLines([]string{fmt.Sprintf("%d more server(s) follow, each only when the one before it is switched", n)}, -1)
	}
	nodeID, endpoint, local := j.payload.NodeID, "", false
	if nodeID == 0 { // the panel's own server
		if err := w.Store.DB.QueryRow("SELECT id FROM nodes WHERE is_local=1 ORDER BY id LIMIT 1").Scan(&nodeID); err != nil {
			j.fail(err.Error())
			return
		}
	}
	if err := w.Store.DB.QueryRow("SELECT endpoint,is_local FROM nodes WHERE id=? AND status<>'joining'", nodeID).Scan(&endpoint, &local); err != nil {
		j.fail("this server is not in the panel any more")
		return
	}
	// Every live site on this server is rendered for the new stack. Engines the
	// stack does not offer become its first engine; the database follows only after success.
	rows, err := w.Store.DB.Query(`SELECT s.id FROM sites s JOIN nodes n ON n.id=s.node_id WHERE n.id=? ORDER BY s.id`, nodeID)
	if err != nil {
		j.fail(err.Error())
		return
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()
	var sites []map[string]any
	moved := map[int64]string{}
	for _, id := range ids {
		_, call, skip, err := w.sitePayload(id)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && skip) {
			continue
		}
		if err != nil {
			j.fail(err.Error())
			return
		}
		engine, _ := call["engine"].(string)
		allowed := false
		for _, e := range engines {
			if e == engine {
				allowed = true
			}
		}
		if !allowed {
			call["engine"] = engines[0]
			moved[id] = engine
		}
		sites = append(sites, call)
	}
	started, err := w.Agent.Call(endpoint, "web.stack", map[string]any{"action": "switch", "stack": j.payload.Stack, "sites": sites})
	if err != nil {
		j.fail(err.Error())
		return
	}
	startTask, _ := started["task"].(map[string]any)
	startedAt := fmt.Sprint(startTask["started"])
	w.background(j.finish, func() {
		deadline := time.Now().Add(3 * time.Hour)
		copied := 0 // lines of the agent's switch log already in the job log
		for time.Now().Before(deadline) {
			time.Sleep(3 * time.Second)
			status, err := w.Agent.Call(endpoint, "web.stack", map[string]any{"action": "status"})
			if err != nil {
				continue
			}
			task, _ := status["task"].(map[string]any)
			if logLines, ok := task["log"].([]any); ok && fmt.Sprint(task["started"]) == startedAt {
				var fresh []string
				for i := copied; i < len(logLines); i++ {
					if line, ok := logLines[i].(string); ok {
						fresh = append(fresh, line)
					}
				}
				copied = len(logLines)
				j.log.agentLines(fresh, -1)
			}
			if fmt.Sprint(task["started"]) != startedAt {
				j.fail("the agent restarted during the switch; check the web server state (snapshots in /var/lib/otono/webstack)")
				return
			}
			if busy, _ := task["busy"].(bool); busy {
				continue
			}
			notes := fmt.Sprint(task["notes"])
			if msg, _ := task["error"].(string); msg != "" {
				j.fail(msg + " | " + notes)
				return
			}
			for id := range moved {
				_, _ = w.Store.DB.Exec("UPDATE sites SET engine=? WHERE id=?", engines[0], id)
			}
			// Suspended or skipped sites follow too, or their next apply is refused.
			args := []any{engines[0], nodeID}
			for _, e := range engines {
				args = append(args, e)
			}
			_, _ = w.Store.DB.Exec(`UPDATE sites s JOIN nodes n ON n.id=s.node_id SET s.engine=? WHERE n.id=? AND s.engine NOT IN (`+strings.Repeat("?,", len(engines)-1)+`?)`, args...)
			if local {
				if j.payload.Stack == "openlitespeed" || j.payload.Stack == "lsws" {
					w.addLSPHPVersions(sites)
				}
				_ = w.Store.SetSetting("web.stack", j.payload.Stack)
			} else {
				_, _ = w.Store.DB.Exec("UPDATE nodes SET web_stack=? WHERE id=?", j.payload.Stack, nodeID)
				if php, err := w.Agent.Call(endpoint, "php.stack", map[string]any{"action": "status"}); err == nil {
					StoreNodePHP(w.Store, nodeID, php)
					versions := map[string]bool{}
					for _, site := range sites {
						version, _ := site["phpVersion"].(string)
						if handler := phprt.HandlerFor(engines[0], version); version != "" && handler != phprt.FPM && !versions[version] {
							versions[version] = true
							if err := ConfigureNodePHP(w.Store, w.Agent, endpoint, version, handler); err != nil {
								j.log.agentLines([]string{"Settings of PHP " + version + ": " + err.Error()}, -1)
							}
						}
					}
				}
			}
			// Sites changed while the job built its list (or refused as nginx afterwards)
			// get the new stack too.
			_, _ = w.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) SELECT 'site.apply','queued',CONCAT('{"siteId":',s.id,'}') FROM sites s JOIN accounts a ON a.id=s.account_id JOIN nodes n ON n.id=s.node_id WHERE n.id=? AND a.status='active' AND s.status NOT IN ('suspended','terminated')`, nodeID)
			// Sites that show the suspended page: the switch leaves suspended sites out.
			_, _ = w.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('web.pages','queued','{"mode":"existing"}')`)
			_ = w.Store.Audit(0, "system", "web.stack.applied", "server", "", map[string]any{"node": nodeID, "stack": j.payload.Stack, "sites": len(sites), "movedToApache": len(moved), "notes": task["notes"]})
			// Only now: a switch that failed must not go on to the next server.
			if next := j.payload.NextNodes; len(next) > 0 {
				if err := queueStack(w.Store, j.payload.Stack, next[0], next[1:], j.payload.ForAll); err != nil {
					j.fail("this server is switched, but the next one could not be queued: " + err.Error())
					return
				}
			} else if j.payload.ForAll {
				if err := w.Store.SetSetting(store.CommonStackKey, j.payload.Stack); err != nil {
					j.log.agentLines([]string{"Not kept for servers that join later: " + err.Error()}, -1)
				}
			}
			j.done()
			return
		}
		j.fail("the switch did not finish in 3 hours; check the web server state")
	})
}

// jobPanelUpdate hands a panel update to the agent, which restarts the panel.
func (w *Worker) jobPanelUpdate(j *job) {
	// The agent stages and checks the bundle, backs up, then starts a helper that
	// restarts the panel about 10 seconds later; the result is reported after that.
	if len(longJobSlots) > 0 {
		// Wait for running customer jobs; the update is picked again on the next tick.
		_, _ = w.Store.DB.Exec("UPDATE jobs SET status='queued', started_at=NULL WHERE id=?", j.id)
		return
	}
	var endpoint string
	if err := w.Store.ControlEndpoint(&endpoint); err != nil {
		j.fail("local node: " + err.Error())
		return
	}
	url := updatesched.URL(w.Store) // the channel the version was checked on
	updateHandedOff.Store(true)
	result, err := w.Agent.Call(endpoint, "panel.update", map[string]any{"url": url, "version": j.payload.Version})
	if err != nil {
		updateHandedOff.Store(false)
		j.fail(err.Error())
		return
	}
	// The helper restarts otonod within minutes; if that never happens, jobs resume.
	time.AfterFunc(45*time.Minute, func() { updateHandedOff.Store(false) })
	_ = w.Store.Audit(0, "system", "panel.update.started", "server", "", result)
	j.done()
}
