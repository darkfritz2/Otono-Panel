package detectsched

// The panel's side of a connected Imunify (docs/IMUNIFY.md): the lists of accounts and sites
// the agent hands to it, and pausing our own scheduled scans, automatic quarantine and check
// of new files while it runs, so that two scanners do not handle the same file.

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"sync"
	"time"

	"otonopanel/v3/internal/notify"
	"otonopanel/v3/internal/selfupdate"
)

// ImunifySettings is the administrator's choice (setting imunify.settings).
type ImunifySettings struct {
	Pause     bool    `json:"pause"`     // our automatic scans rest while Imunify runs
	Customers bool    `json:"customers"` // customers may open the page for their own account
	Nodes     []int64 `json:"nodes"`     // servers with a connection
}

func LoadImunifySettings(db *sql.DB) ImunifySettings {
	s := ImunifySettings{}
	var raw []byte
	if db.QueryRow("SELECT setting_value FROM settings WHERE setting_key='imunify.settings'").Scan(&raw) == nil {
		_ = json.Unmarshal(raw, &s)
	}
	if s.Nodes == nil {
		s.Nodes = []int64{}
	}
	return s
}

func SaveImunifySettings(db *sql.DB, s ImunifySettings) error {
	return saveSetting(db, "imunify.settings", s)
}

func (s ImunifySettings) connected(nodeID int64) bool {
	for _, id := range s.Nodes {
		if id == nodeID {
			return true
		}
	}
	return false
}

// imunifyActive: node id to whether the product runs there, as the last sync saw it.
var imunifyActive sync.Map

// Active is true when the product ran on the connected node at the last sync.
func (s ImunifySettings) Active(nodeID int64) bool {
	on, _ := imunifyActive.Load(nodeID)
	return s.connected(nodeID) && on == true
}

// imunifyPaused is true when our automatic scans rest on the node. Until the first sync after
// a start of the panel the state is unknown and counts as running; it is known within a minute.
func imunifyPaused(s ImunifySettings, nodeID int64) bool {
	on, known := imunifyActive.Load(nodeID)
	return s.Pause && s.connected(nodeID) && (!known || on == true)
}

// onNode is the settings as they count on a node: a paused one does nothing by itself. What a
// person starts still runs.
func (s MalwareSettings) onNode(im ImunifySettings, nodeID int64) MalwareSettings {
	if imunifyPaused(im, nodeID) {
		s.AutoTake, s.AutoClean = false, false
		// Without news for a while nobody knows whether anything scans there: our scans come
		// back. They move no file, because the product may still run.
		if !ImunifyLost(nodeID) {
			s.Enabled, s.Watch = false, false
		}
	}
	return s
}

// SyncImunify sends a node its lists and remembers whether the product runs.
// shortcut: one request of up to 1 MB, some thousands of sites; send it in parts when a
// server has more (the error is in the log and on the card).
func SyncImunify(db *sql.DB, nodeID int64, endpoint string) error {
	packages, main := map[int64]string{}, map[int64]string{}
	rows, err := db.Query("SELECT a.id,a.domain,COALESCE(p.name,'') FROM accounts a LEFT JOIN packages p ON p.id=a.package_id WHERE a.node_id=?", nodeID)
	if err != nil {
		return err
	}
	for rows.Next() {
		var id int64
		var domain, name string
		if rows.Scan(&id, &domain, &name) == nil {
			main[id], packages[id] = domain, name
		}
	}
	rows.Close()
	byAccount := map[int64][]map[string]any{}
	for _, s := range sites(db, nodeID) {
		byAccount[s.accountID] = append(byAccount[s.accountID], map[string]any{"domain": s.domain, "root": s.root, "main": s.domain == main[s.accountID]})
	}
	list := []map[string]any{}
	for _, a := range accounts(db, nodeID) {
		if a.active {
			list = append(list, map[string]any{"username": a.username, "package": packages[a.id], "sites": byAccount[a.id]})
		}
	}
	var out struct{ Connected, Active bool }
	if err := call(endpoint, "imunify.sync", map[string]any{"version": selfupdate.Version, "accounts": list}, &out); err != nil {
		return err
	}
	imunifyActive.Store(nodeID, out.Active)
	imunifyFailed.Delete(nodeID)
	return nil
}

// imunifyFailure is a row of failed syncs of one node.
type imunifyFailure struct {
	text  string // the last one
	since time.Time
	count int
	told  bool // the administrator knows
}

// After so many failures in a row, over at least so long, the state of a node counts as lost.
const (
	imunifyLostCount = 3
	imunifyLostAfter = 15 * time.Minute
)

func (f imunifyFailure) lost(now time.Time) bool {
	return f.count >= imunifyLostCount && now.Sub(f.since) >= imunifyLostAfter
}

// imunifyFailed: node id to its imunifyFailure.
var imunifyFailed, imunifyBusy sync.Map

func imunifyFailureOf(nodeID int64) imunifyFailure {
	v, _ := imunifyFailed.Load(nodeID)
	f, _ := v.(imunifyFailure)
	return f
}

// ImunifySyncError is why the last lists did not reach the node, or "".
func ImunifySyncError(nodeID int64) string { return imunifyFailureOf(nodeID).text }

// ImunifyLost is true when the node gave no state for so long that our scans run again.
func ImunifyLost(nodeID int64) bool { return imunifyFailureOf(nodeID).lost(time.Now()) }

// imunifyFail counts one more failed sync and tells the administrator once per row of them.
func imunifyFail(db *sql.DB, nodeID int64, why string, now time.Time) {
	f := imunifyFailureOf(nodeID)
	if f.count == 0 {
		f.since = now
	}
	f.text, f.count = why, f.count+1
	if f.lost(now) && !f.told && LoadImunifySettings(db).Pause {
		f.told = true
		var name string
		_ = db.QueryRow("SELECT name FROM nodes WHERE id=?", nodeID).Scan(&name)
		notify.Admin(db, "security_detection", "The connection to Imunify fails on "+name,
			fmt.Sprintf("The server %s has not taken the lists for Imunify for a while, so the panel does not know whether Imunify still runs there.\n\nError: %s\n\nThe panel's own automatic scans run there again until the connection works. The automatic quarantine keeps resting. See Security > Malware scanner > Imunify.", name, why))
	}
	imunifyFailed.Store(nodeID, f)
}

// imunifyTick syncs the connected nodes every five minutes, and at once when a node's state is
// not known yet.
func imunifyTick(db *sql.DB, now time.Time) {
	s := LoadImunifySettings(db)
	for _, n := range nodes(db) {
		if _, known := imunifyActive.Load(n.id); !s.connected(n.id) || known && now.Minute()%5 != 0 {
			continue
		}
		if _, busy := imunifyBusy.LoadOrStore(n.id, true); busy {
			continue
		}
		go func() {
			defer imunifyBusy.Delete(n.id)
			if err := SyncImunify(db, n.id, n.endpoint); err != nil {
				imunifyFail(db, n.id, err.Error(), now)
				log.Printf("imunify: lists of node %d: %v", n.id, err)
			}
		}()
	}
}
