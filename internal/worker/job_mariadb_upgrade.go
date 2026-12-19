// The upgrade of the local MariaDB, where the panel keeps its own data.

package worker

import "time"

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
	if err := w.Store.DB.QueryRow("SELECT endpoint FROM nodes WHERE is_local=1 ORDER BY id LIMIT 1").Scan(&endpoint); err != nil {
		j.fail("local node: " + err.Error())
		return
	}
	updateHandedOff.Store(true)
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
