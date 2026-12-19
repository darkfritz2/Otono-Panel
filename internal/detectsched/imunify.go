package detectsched

// The panel's side of a connected Imunify (docs/IMUNIFY.md): the lists of accounts and sites
// the agent hands to it, and pausing our own scheduled scans, automatic quarantine and check
// of new files while it runs, so that two scanners do not handle the same file.

import (
	"database/sql"
	"encoding/json"
	"log"
	"sync"
	"time"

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
		s.Enabled, s.AutoTake, s.Watch = false, false, false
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

// imunifyFailed: node id to why its last sync failed. Its scans may rest on an old state.
var imunifyFailed, imunifyBusy sync.Map

// ImunifySyncError is why the last lists did not reach the node, or "".
func ImunifySyncError(nodeID int64) string {
	text, _ := imunifyFailed.Load(nodeID)
	s, _ := text.(string)
	return s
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
				imunifyFailed.Store(n.id, err.Error())
				log.Printf("imunify: lists of node %d: %v", n.id, err)
			}
		}()
	}
}
