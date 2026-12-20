// Package updatesched checks the update URL for a newer signed panel release and,
// depending on update.mode, e-mails the administrator (notify) or installs it in the
// chosen hour (auto). It also reports the result of an update after the restart.
package updatesched

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"time"

	"otonopanel/v3/internal/agent"
	"otonopanel/v3/internal/notify"
	"otonopanel/v3/internal/selfupdate"
	"otonopanel/v3/internal/store"
)

// ErrBusy is returned by Queue when an update is already on its way.
var ErrBusy = errors.New("a panel update is already queued or running")

// text reads a string setting ("" when it is unset).
func text(st *store.Store, key string) string { v, _ := st.Setting(key, "").(string); return v }

// Latest is the newest version seen by the last successful check ("" when none).
func Latest(st *store.Store) string {
	latest, _ := st.Setting("update.latest", map[string]any{}).(map[string]any)
	v, _ := latest["version"].(string)
	return v
}

// URL is the release location for the chosen channel ("" when no URL is set). Channels are
// subfolders of the release URL: <url>/stable/latest.json, <url>/edge/latest.json. An empty
// channel uses the URL as given (bundles published before channels existed).
func URL(st *store.Store) string {
	base := text(st, "update.url")
	if base == "" {
		return ""
	}
	if ch := text(st, "update.channel"); ch == "stable" || ch == "edge" {
		return base + "/" + ch
	}
	return base
}

// Check fetches and verifies the manifest at the channel's URL and records the result.
func Check(db *sql.DB) (selfupdate.Manifest, error) {
	st := &store.Store{DB: db}
	url := URL(st)
	if url == "" {
		return selfupdate.Manifest{}, errors.New("no update URL is set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	m, err := selfupdate.Fetch(ctx, url)
	_ = st.SetSetting("update.checkedAt", time.Now().UTC().Format(time.RFC3339))
	if err != nil {
		_ = st.SetSetting("update.checkError", err.Error())
		return m, err
	}
	_ = st.SetSetting("update.checkError", "")
	_ = st.SetSetting("update.latest", map[string]any{"version": m.Version, "published": m.Published, "notes": m.Notes})
	return m, nil
}

// Queue adds a panel.update job for version unless one is queued or running.
func Queue(db *sql.DB, version string) (int64, error) {
	var busy int
	if err := db.QueryRow("SELECT COUNT(*) FROM jobs WHERE type='panel.update' AND status IN ('queued','running')").Scan(&busy); err != nil {
		return 0, err
	}
	if busy > 0 {
		return 0, ErrBusy
	}
	payload, _ := json.Marshal(map[string]string{"version": version})
	res, err := db.Exec("INSERT INTO jobs(type,status,payload) VALUES ('panel.update','queued',?)", string(payload))
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// Status asks the local agent for the last update result.
func Status(db *sql.DB) (map[string]any, error) {
	var endpoint string
	if err := db.QueryRow("SELECT endpoint FROM nodes WHERE is_local=1 ORDER BY id LIMIT 1").Scan(&endpoint); err != nil {
		return nil, fmt.Errorf("local node: %w", err)
	}
	return (agent.Client{}).Call(endpoint, "panel.update.status", map[string]any{})
}

// report tells the administrator once how the last update ended.
func report(db *sql.DB) {
	st := &store.Store{DB: db}
	result, err := Status(db)
	if err != nil {
		return
	}
	status, _ := result["status"].(map[string]any)
	finished, _ := status["finished"].(string)
	if finished == "" || finished == text(st, "update.reported") {
		return
	}
	_ = st.SetSetting("update.reported", finished)
	state, _ := status["state"].(string)
	from, _ := status["from"].(string)
	to, _ := status["to"].(string)
	message, _ := status["message"].(string)
	_ = st.Audit(0, "system", "panel.update."+state, "server", "", map[string]any{"from": from, "to": to, "message": message})
	// A version that was rolled back is not tried again automatically.
	if state == "rolled_back" || state == "failed" {
		_ = st.SetSetting("update.autoTried", to)
	} // not_applied: retried next day
	subject := map[string]string{"ok": "panel updated to " + to, "rolled_back": "panel update to " + to + " was rolled back", "not_applied": "panel update to " + to + " was not applied"}[state]
	if subject == "" {
		subject = "panel update to " + to + " failed"
	}
	notify.Admin(db, "panel_update", subject, fmt.Sprintf("Panel update %s -> %s: %s.\n%s", from, to, state, message))
}

// tick is one scheduler pass: report the last update, refresh the check when it is
// over 6 hours old, then notify or queue an install as update.mode says.
func tick(db *sql.DB) {
	st := &store.Store{DB: db}
	report(db)
	if URL(st) == "" {
		return
	}
	if checked, err := time.Parse(time.RFC3339, text(st, "update.checkedAt")); err != nil || time.Since(checked) > 6*time.Hour {
		if _, err := Check(db); err != nil {
			log.Printf("update check: %v", err)
		}
	}
	latest := Latest(st)
	if latest == "" || !selfupdate.Newer(latest, selfupdate.Version) {
		return
	}
	switch text(st, "update.mode") {
	case "notify":
		if text(st, "update.notified") != latest {
			_ = st.SetSetting("update.notified", latest)
			notify.Admin(db, "panel_update", "panel update "+latest+" is available",
				fmt.Sprintf("Otono Panel %s is available (installed: %s). Install it under Server > Updates.", latest, selfupdate.Version))
		}
	case "auto":
		// update.hour is in the server's local time.
		hour, _ := st.Setting("update.hour", float64(3)).(float64)
		// One automatic try per version: a rolled back release waits for the administrator.
		// One attempt a day; an attempt that failed before installing is tried again the next day.
		today := latest + "@" + time.Now().Format("2006-01-02")
		if tried := text(st, "update.autoTried"); time.Now().Hour() == int(hour) && tried != latest && tried != today {
			if _, err := Queue(db, latest); err == nil {
				_ = st.SetSetting("update.autoTried", today)
			}
		}
	}
}

// Start runs the first pass after one minute, then one every 10 minutes.
func Start(ctx context.Context, db *sql.DB) {
	go func() {
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Minute):
		}
		tick(db)
		crsTick(db)
		ticker := time.NewTicker(10 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				tick(db)
				crsTick(db)
			}
		}
	}()
}
