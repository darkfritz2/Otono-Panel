// Package geoip looks up the country of an IP address in a local MMDB file. The file
// can be missing at start and can be replaced while otonod runs: every lookup checks
// the file's modification time and reloads the file when it is newer.
package geoip

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/oschwald/maxminddb-golang"
)

// Manager holds the open database. mu guards db and mtime; a reader keeps it while it uses
// db, because reload closes the old one.
type Manager struct {
	path  string
	mu    sync.RWMutex
	db    *maxminddb.Reader
	mtime time.Time
}

// record is the part of an MMDB entry the panel reads.
type record struct {
	Country struct {
		ISOCode string `maxminddb:"iso_code"`
	} `maxminddb:"country"`
}

// New returns a manager for path. It never fails: the error result is always nil.
func New(path string) (*Manager, error) {
	m := &Manager{path: path}
	// A missing database is a valid initial state: the administrator can load
	// it later through the GeoIP update job. Lookup will retry loading.
	if err := m.reload(); err != nil {
		return m, nil
	}
	return m, nil
}

// reload opens the file again when it is newer than the loaded copy, then closes the
// old reader. Callers must not hold mu.
func (m *Manager) reload() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	info, err := os.Stat(m.path)
	if err != nil {
		return err
	}
	if m.db != nil && !info.ModTime().After(m.mtime) {
		return nil
	}
	db, err := maxminddb.Open(m.path)
	if err != nil {
		return err
	}
	old := m.db
	m.db = db
	m.mtime = info.ModTime()
	if old != nil {
		_ = old.Close()
	}
	return nil
}

// Lookup returns the ISO country code of ip, or false when the address is unknown or
// no database is loaded.
func (m *Manager) Lookup(ip netip.Addr) (string, bool) {
	if m == nil || !ip.IsValid() {
		return "", false
	}
	_ = m.reload()
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.db == nil {
		return "", false
	}
	var value record
	err := m.db.Lookup(net.IP(ip.AsSlice()), &value)
	if err != nil || value.Country.ISOCode == "" {
		return "", false
	}
	return value.Country.ISOCode, true
}

// Status describes the loaded database for the admin GeoIP page.
func (m *Manager) Status() map[string]any {
	if m == nil {
		return map[string]any{"available": false}
	}
	_ = m.reload()
	m.mu.RLock()
	defer m.mu.RUnlock()
	status := map[string]any{"available": m.db != nil, "path": m.path, "modified": m.mtime}
	if info, err := os.Stat(m.path); err == nil {
		status["size"] = info.Size()
	}
	if m.db != nil {
		status["databaseType"] = m.db.Metadata.DatabaseType
		status["buildEpoch"] = m.db.Metadata.BuildEpoch
	}
	return status
}

// Validate checks that path is a readable MMDB file.
func Validate(path string) error {
	db, err := maxminddb.Open(path)
	if err != nil {
		return err
	}
	defer db.Close()
	if db.Metadata.DatabaseType == "" {
		return fmt.Errorf("not an MMDB country database")
	}
	return nil
}

var _ = time.Second
