// The upgrade of a server's MariaDB: the panel's own, which holds the panel's data too, or another's.

package worker

import (
	"encoding/json"
	"fmt"
	"time"
)

// jobMariadbUpgrade has the agent check and prepare everything, and hand the upgrade to a unit of
// its own. The job ends there, because the panel is stopped meanwhile: the outcome is in the agent's
// status file, which the upgrade page shows.
func (w *Worker) jobMariadbUpgrade(j *job) {
	if len(longJobSlots) > 0 {
		// Wait for running customer jobs; the upgrade is picked again on the next tick.
		_, _ = w.Store.DB.Exec("UPDATE jobs SET status='queued', started_at=NULL WHERE id=?", j.id)
		return
	}
	var endpoint string
	if err := w.Store.ControlEndpoint(&endpoint); err != nil {
		j.fail("local node: " + err.Error())
		return
	}
	remote := false
	if j.payload.NodeID > 0 {
		var local bool
		if err := w.Store.DB.QueryRow("SELECT endpoint,is_local FROM nodes WHERE id=?", j.payload.NodeID).Scan(&endpoint, &local); err != nil {
			j.fail("the server: " + err.Error())
			return
		}
		remote = !local
	}
	updateHandedOff.Store(true)
	if remote {
		// shortcut: every server's jobs wait, not only this one's; tell them apart when that is noticed.
		w.background(j.finish, func() {
			defer updateHandedOff.Store(false)
			w.remoteMariadbUpgrade(j, endpoint)
		})
		return
	}
	result, err := w.Agent.Call(endpoint, "mariadb.upgrade", map[string]any{"target": j.payload.Version})
	if err != nil {
		updateHandedOff.Store(false)
		j.fail(err.Error())
		return
	}
	// Normally the panel is stopped within seconds and starts afresh. When the upgrade ended
	// before that, the jobs go on.
	go func() {
		time.Sleep(time.Minute)
		// As Start does: an agent that never settles must not stop the queue for good.
		for deadline := time.Now().Add(45 * time.Minute); !w.updateSettled() && time.Now().Before(deadline); {
			time.Sleep(10 * time.Second)
		}
		updateHandedOff.Store(false)
	}()
	_ = w.Store.Audit(0, "system", "mariadb.upgrade.started", "server", "", result)
	j.finish("completed", "handed over: the outcome is on Databases > Database servers")
}

// remoteMariadbUpgrade starts the upgrade on another server and stays until it is over: the panel
// runs on, and no job may use that server's databases meanwhile.
func (w *Worker) remoteMariadbUpgrade(j *job, endpoint string) {
	var before struct{ Started bool }
	_ = json.Unmarshal(j.raw, &before)
	if !before.Started { // else a restart of the panel cut the job off while the server went on
		result, err := w.Agent.Call(endpoint, "mariadb.upgrade", map[string]any{"target": j.payload.Version})
		if err != nil {
			j.fail(err.Error())
			return
		}
		_, _ = w.Store.DB.Exec("UPDATE jobs SET payload=JSON_SET(payload,'$.started',TRUE) WHERE id=?", j.id)
		_ = w.Store.Audit(0, "system", "mariadb.upgrade.started", "server", fmt.Sprint(j.payload.NodeID), result)
	}
	unanswered, shown := 0, ""
	for deadline := time.Now().Add(12 * time.Hour); time.Now().Before(deadline); {
		time.Sleep(5 * time.Second)
		info, err := w.Agent.Call(endpoint, "mariadb.upgrade.info", map[string]any{})
		if err != nil {
			if unanswered++; unanswered > 60 { // over five minutes
				j.fail("the server does not answer any more; its upgrade may still run: " + err.Error())
				return
			}
			continue
		}
		unanswered = 0
		jobActive(j.id, 0)
		last, _ := info["last"].(map[string]any)
		state, _ := last["state"].(string)
		if step, _ := last["step"].(string); step != "" && step != shown {
			shown = step
			j.log.step("%s", step)
		}
		if info["running"] == true {
			continue
		}
		message, _ := last["message"].(string)
		switch state {
		case "ok":
			j.finish("completed", message)
			return
		case "running": // between the unit's end and its last word, or cut off by a reboot
			if unanswered = 0; time.Until(deadline) > 5*time.Minute {
				deadline = time.Now().Add(5 * time.Minute)
			}
		default:
			j.fail(message)
			return
		}
	}
	j.fail("the upgrade did not say how it ended: see Databases > Database servers")
}
