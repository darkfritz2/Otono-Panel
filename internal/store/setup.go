package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
)

// The setup wizard (docs/INSTALLATION.md): install.sh without options puts only the panel on the server,
// and the first administrator to sign in chooses the rest.

// SetupKey is the setting with the wizard's state. A panel without it is set up.
const SetupKey = "panel.setup"

// PlannedAccountsKey is the setting with the addresses of the servers for accounts that were named in the
// wizard or the installer and have no entry yet.
const PlannedAccountsKey = "nodes.planned_accounts"

// OpenDNSKey: the servers that hold the accounts answer DNS themselves, so the first one that joins opens port 53.
const OpenDNSKey = "dns.open_on_join"

// States of Setup.
const (
	SetupOpen    = "open"
	SetupRunning = "running"
	SetupFailed  = "failed"
	SetupDone    = "done"
)

// SetupChoices is what the wizard asks.
type SetupChoices struct {
	Mode           string   `json:"mode"` // "all": everything on this server; "panel": accounts on other servers
	AccountServers []string `json:"accountServers"`
	DNS            string   `json:"dns"` // "accounts": on the servers that hold the accounts; "separate"
	DNSServers     []string `json:"dnsServers"`
	Hostname       string   `json:"hostname"` // empty: as it is
}

// SetupStep is one line of the wizard's progress page.
type SetupStep struct {
	Label  string `json:"label"`
	Status string `json:"status"` // waiting, running, done, failed
	Note   string `json:"note"`
}

// Setup is the state of the wizard.
type Setup struct {
	Status  string       `json:"status"`
	Choices SetupChoices `json:"choices"`
	Steps   []SetupStep  `json:"steps"`
}

// LoadSetup reads the wizard's state.
func (s *Store) LoadSetup() (Setup, error) {
	var raw []byte
	err := s.DB.QueryRow("SELECT setting_value FROM settings WHERE setting_key=?", SetupKey).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return Setup{Status: SetupDone}, nil
	}
	var out Setup
	if err == nil {
		err = json.Unmarshal(raw, &out)
	}
	return out, err
}

// addressList reads the comma-separated addresses that the installer wrote into v3.env.
func addressList(text string) []string {
	out := []string{}
	for _, raw := range strings.Split(text, ",") {
		if addr, err := netip.ParseAddr(strings.TrimSpace(raw)); err == nil && !slices.Contains(out, addr.String()) {
			out = append(out, addr.String())
		}
	}
	return out
}
