// Package securitysched runs the periodic security tasks. Every minute it collects
// failed logins from the agents; every five minutes it runs the process killer and
// the leech-protection scan.
package securitysched

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strconv"
	"sync/atomic"
	"time"

	"otonopanel/v3/internal/agent"
	"otonopanel/v3/internal/notify"
	"otonopanel/v3/internal/store"
)

// Collect pulls authentication failures from every node agent and records them
// in the same login_failures table used by panel authentication.
func Collect(db *sql.DB) error {
	rows, err := db.Query("SELECT endpoint FROM nodes WHERE status<>'joining' AND role<>'dns' AND replaced_by IS NULL")
	if err != nil {
		return err
	}
	endpoints := []string{}
	for rows.Next() {
		var endpoint string
		if rows.Scan(&endpoint) == nil {
			endpoints = append(endpoints, endpoint)
		}
	}
	rows.Close()
	for _, endpoint := range endpoints {
		result, err := (agent.Client{}).Call(endpoint, "auth.events", map[string]any{})
		if err != nil {
			continue
		}
		events, _ := result["events"].([]any)
		for _, raw := range events {
			event, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			username, _ := event["username"].(string)
			ip, _ := event["ip"].(string)
			service, _ := event["service"].(string)
			if service == "" {
				service = "unknown"
			}
			if username == "" && ip == "" {
				continue
			}
			_, _ = db.Exec("INSERT INTO login_failures(username,ip,service) VALUES (?,?,?)", username, ip, service)
		}
	}
	return nil
}

// KillProcesses runs the background process killer when the admin enabled it: account
// processes named on the list (IRC bots, miners) are killed on every node.
func KillProcesses(db *sql.DB) error {
	setting := func(key string, value any) bool {
		var raw []byte
		if db.QueryRow("SELECT setting_value FROM settings WHERE setting_key=?", key).Scan(&raw) != nil {
			return false
		}
		return json.Unmarshal(raw, value) == nil
	}
	var enabled bool
	var names []string
	if !setting("security.prockill.enabled", &enabled) || !enabled {
		return nil
	}
	if !setting("security.prockill.names", &names) || len(names) == 0 {
		return nil
	}
	rows, err := db.Query("SELECT endpoint FROM nodes WHERE status<>'joining' AND role<>'dns' AND replaced_by IS NULL")
	if err != nil {
		return err
	}
	endpoints := []string{}
	for rows.Next() {
		var endpoint string
		if rows.Scan(&endpoint) == nil {
			endpoints = append(endpoints, endpoint)
		}
	}
	rows.Close()
	for _, endpoint := range endpoints {
		result, err := (agent.Client{}).Call(endpoint, "security.prockill", map[string]any{"names": names})
		if err != nil {
			continue
		}
		if killed, _ := result["killed"].([]any); len(killed) > 0 {
			_ = (&store.Store{DB: db}).Audit(0, "system", "security.prockill.killed", "node", endpoint, map[string]any{"killed": killed})
		}
	}
	return nil
}

// LeechScan checks every leech-protected directory of active accounts: logins used from
// too many addresses in two hours are disabled by the agent, recorded and reported.
func LeechScan(db *sql.DB) error {
	rows, err := db.Query(`SELECT l.account_id,l.path,l.max_logins,l.notify_email,a.username,a.home_dir,a.user_id,n.endpoint
		FROM leech_protection l JOIN accounts a ON a.id=l.account_id JOIN nodes n ON n.id=a.node_id WHERE a.status='active'`)
	if err != nil {
		return err
	}
	type item struct {
		accountID, userID                     int64
		path, email, username, home, endpoint string
		max                                   int
	}
	items := []item{}
	for rows.Next() {
		var it item
		if rows.Scan(&it.accountID, &it.path, &it.max, &it.email, &it.username, &it.home, &it.userID, &it.endpoint) == nil {
			items = append(items, it)
		}
	}
	rows.Close()
	for _, it := range items {
		sites := []any{}
		if siteRows, err := db.Query("SELECT domain,document_root FROM sites WHERE account_id=? AND engine='apache' AND status NOT IN ('suspended','terminated')", it.accountID); err == nil {
			for siteRows.Next() {
				var domain, root string
				if siteRows.Scan(&domain, &root) == nil {
					sites = append(sites, map[string]any{"domain": domain, "root": root})
				}
			}
			siteRows.Close()
		}
		if len(sites) == 0 {
			continue
		}
		reenabled := map[string]any{}
		if reRows, err := db.Query("SELECT login,TIMESTAMPDIFF(SECOND,reenabled_at,UTC_TIMESTAMP()) FROM leech_reenables WHERE account_id=? AND path=? AND reenabled_at > UTC_TIMESTAMP() - INTERVAL 3 HOUR", it.accountID, it.path); err == nil {
			for reRows.Next() {
				var login string
				var age int64
				if reRows.Scan(&login, &age) == nil {
					// The agent wants the re-enable time as a Unix time. The age comes from the
					// database clock.
					reenabled[login] = float64(time.Now().Unix() - age)
				}
			}
			reRows.Close()
		}
		result, err := (agent.Client{}).Call(it.endpoint, "leech.scan", map[string]any{"username": it.username, "homeDir": it.home, "path": it.path, "maxLogins": it.max, "sites": sites, "reenabled": reenabled})
		if err != nil {
			continue
		}
		disabled, _ := result["disabled"].([]any)
		for _, raw := range disabled {
			entry, _ := raw.(map[string]any)
			login, _ := entry["user"].(string)
			addresses, _ := entry["addresses"].(float64)
			_, _ = db.Exec("INSERT INTO leech_events(account_id,path,login,addresses) VALUES (?,?,?,?)", it.accountID, it.path, login, int(addresses))
			_ = (&store.Store{DB: db}).Audit(0, "system", "leech.disabled", "account", strconv.FormatInt(it.accountID, 10), map[string]any{"path": it.path, "login": login, "addresses": int(addresses)})
			subject := "Leech protection disabled a login"
			message := fmt.Sprintf("The login %q of the protected folder %s (account %s) was used from %d addresses within two hours, more than the %d allowed, and has been disabled. Re-enable it in Directory Privacy once its password is changed.", login, it.path, it.username, int(addresses), it.max)
			// The alert address is set by the account owner and never confirmed: rate-limited.
			if it.email != "" {
				notify.AddressLimited(db, "leech:"+strconv.FormatInt(it.accountID, 10), it.email, subject, message)
			} else {
				notify.User(db, "leech.disabled", it.userID, subject, message)
			}
		}
	}
	return nil
}

// leechRunning is true while a leech scan runs, so a slow scan is not started twice.
var leechRunning atomic.Bool

// Start runs the tasks on one goroutine; only the leech scan runs beside it, guarded
// by leechRunning. The API can also call Collect, and nothing stops that call from
// running beside this one.
func Start(ctx context.Context, db *sql.DB) {
	go func() {
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		_ = Collect(db)
		tick := 0
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_ = Collect(db)
				if tick++; tick%5 == 0 {
					_ = KillProcesses(db)
					// The scan reads up to 32 MB of logs per site: never let it hold up Collect.
					if leechRunning.CompareAndSwap(false, true) {
						go func() { defer leechRunning.Store(false); _ = LeechScan(db) }()
					}
				}
			}
		}
	}()
}
