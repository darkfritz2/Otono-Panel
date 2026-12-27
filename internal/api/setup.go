package api

// The setup wizard of a new panel (docs/INSTALLATION.md): install.sh without options installs the panel
// alone, and the first administrator who signs in says what the server is for. The work is a job
// (worker/job_setup.go); this file checks the answers and reports how far it is.

import (
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"

	"otonopanel/v3/internal/notify"
	"otonopanel/v3/internal/store"
	"otonopanel/v3/internal/worker"
)

var setupMu sync.Mutex // two presses of Install must not queue it twice

// loadSetup reads the wizard's state; a run whose job is gone (a restart of the panel) counts as failed.
func (s *Server) loadSetup() (store.Setup, error) {
	setup, err := s.Store.LoadSetup()
	if err != nil || setup.Status != store.SetupRunning {
		return setup, err
	}
	var active int
	if err := s.Store.DB.QueryRow("SELECT COUNT(*) FROM jobs WHERE type='panel.setup' AND status IN ('queued','running')").Scan(&active); err != nil {
		return setup, err
	}
	if active == 0 {
		// It may have ended between the two queries.
		if setup, err = s.Store.LoadSetup(); err == nil && setup.Status == store.SetupRunning {
			setup.Status = store.SetupFailed
			for i := range setup.Steps {
				if setup.Steps[i].Status == "running" {
					setup.Steps[i].Status, setup.Steps[i].Note = "failed", "The panel was restarted meanwhile"
				}
			}
		}
	}
	return setup, err
}

// setupOpen reports whether the wizard is still to be finished, for the answer of a sign-in.
func (s *Server) setupOpen(role string) bool {
	if role != "admin" {
		return false
	}
	setup, err := s.Store.LoadSetup()
	return err == nil && setup.Status != store.SetupDone
}

// getSetup: GET /api/setup.
func (s *Server) getSetup(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	setup, err := s.loadSetup()
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	out := map[string]any{"status": setup.Status, "steps": setup.Steps}
	if setup.Status == store.SetupDone {
		// What the last page still needs: the servers that are to be connected.
		out["accountServers"], out["dnsServers"] = s.waitingAccounts(), s.waitingDNS()
		writeJSON(w, 200, out)
		return
	}
	var email string
	_ = s.Store.DB.QueryRow("SELECT email FROM users WHERE id=?", currentUser(r).ID).Scan(&email)
	list, _ := adminAddressList(s.Store.DB)
	hostname := ""
	var endpoint string
	if setup.Status != store.SetupRunning && s.Store.ControlEndpoint(&endpoint) == nil {
		if info, err := s.Agent.Call(endpoint, "network.info", map[string]any{}); err == nil {
			hostname, _ = info["fqdn"].(string)
		}
	}
	if !worker.ValidServerName(hostname) || strings.HasPrefix(hostname, "localhost.") {
		hostname = ""
	}
	out["choices"], out["email"], out["hostname"] = setup.Choices, email, hostname
	out["yours"], out["hosting"] = ownAddress(r), !s.Store.PanelOnly()
	out["addresses"] = strings.FieldsFunc(list, func(c rune) bool { return c == ',' })
	writeJSON(w, 200, out)
}

// ownAddress is the address this request came from, as a list of addresses would name it.
func ownAddress(r *http.Request) string {
	own := clientIP(r)
	if addr, err := netip.ParseAddr(own); err == nil {
		own = addr.Unmap().String()
	}
	return own
}

// plannedAddresses checks the addresses of other servers, each once. A server for accounts may have an
// internal address, a name server needs a public one.
func plannedAddresses(typed []string, public bool, taken []string) (list []string, bad string) {
	list = []string{}
	for _, text := range typed {
		if text = strings.TrimSpace(text); text == "" {
			continue
		}
		addr, err := netip.ParseAddr(text)
		if err != nil || addr.Zone() != "" || !addr.Unmap().IsGlobalUnicast() {
			return nil, text + " is not an IP address of a server"
		}
		text = addr.Unmap().String()
		if public && worker.PublicAddress(text) == "" {
			return nil, text + " is an internal address: a DNS server needs a public one"
		}
		if slices.Contains(taken, text) {
			return nil, text + " is this server, or a server you entered for something else"
		}
		if !slices.Contains(list, text) {
			list = append(list, text)
		}
	}
	return list, ""
}

// startSetup: POST /api/setup. Stores the answers and queues the job; also after a failed run.
func (s *Server) startSetup(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	if sessionFrom(r) == nil {
		writeError(w, 403, "session_required", "Sign in to the panel to set it up; an API token cannot do this")
		return
	}
	var body struct {
		store.SetupChoices
		Email     string   `json:"email"`
		Addresses []string `json:"addresses"` // empty: administrators sign in from anywhere
	}
	if !decode(w, r, &body) {
		return
	}
	c := body.SetupChoices
	invalid := func(message string) { writeError(w, 400, "validation_failed", message) }
	if c.Mode != "all" && c.Mode != "panel" {
		invalid("Choose what this server will do")
		return
	}
	if c.DNS != "accounts" && c.DNS != "separate" {
		invalid("Choose where DNS should run")
		return
	}
	own := []string{}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil {
				own = append(own, p.Addr().String())
			}
		}
	}
	var bad string
	if c.Mode == "all" {
		c.AccountServers = []string{}
	} else if c.AccountServers, bad = plannedAddresses(c.AccountServers, false, own); bad != "" {
		invalid(bad)
		return
	}
	if c.DNS == "accounts" {
		c.DNSServers = []string{}
	} else if c.DNSServers, bad = plannedAddresses(c.DNSServers, true, append(own, c.AccountServers...)); bad != "" {
		invalid(bad)
		return
	} else if len(c.DNSServers) == 0 {
		invalid("Enter the IP address of each DNS server")
		return
	}
	if len(c.AccountServers) > 50 || len(c.DNSServers) > 19 {
		invalid("At most 50 servers for accounts and 19 DNS servers here; add the others on the Servers page")
		return
	}
	c.Hostname = strings.ToLower(strings.TrimSpace(c.Hostname))
	if c.Hostname != "" && !worker.ValidServerName(c.Hostname) {
		invalid("The host name must be a full name such as panel.example.com")
		return
	}
	body.Email = strings.TrimSpace(body.Email)
	if len(body.Email) > 254 || !notify.AddrRE.MatchString(body.Email) {
		invalid("Enter the administrator's e-mail address")
		return
	}
	addresses, ok := cleanAddresses(body.Addresses)
	if !ok {
		invalid("Enter at most 50 IP addresses or networks such as 203.0.113.0/24")
		return
	}
	if from := ownAddress(r); !tokenIPAllowed(from, strings.Join(addresses, ",")) {
		writeError(w, 409, "lockout", "Your own address ("+from+") is not in the list: you would be signed out")
		return
	}

	setupMu.Lock()
	defer setupMu.Unlock()
	before, err := s.loadSetup()
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	if before.Status == store.SetupDone || before.Status == store.SetupRunning {
		writeError(w, 409, "conflict", "The setup is running or finished already: load the page again")
		return
	}
	if c.Mode == "panel" && !s.Store.PanelOnly() {
		writeError(w, 409, "conflict", "Mail, DNS and FTP are installed here already: keep “Everything on this server”. You can keep accounts off it later, on the Servers page")
		return
	}
	user := currentUser(r)
	for _, save := range []func() error{
		func() error { return s.Store.SetSetting(settingAdminAddresses, addresses) },
		func() error { return s.Store.SetSetting(store.PlannedAccountsKey, c.AccountServers) },
		func() error { return s.Store.SetSetting(store.PlannedDNSKey, c.DNSServers) },
		func() error {
			_, err := s.Store.DB.Exec("UPDATE users SET email=? WHERE id=?", body.Email, user.ID)
			return err
		},
		// Failed jobs, expiring certificates and the like go there.
		func() error {
			_, err := s.Store.DB.Exec("UPDATE monitor_settings SET alert_email=? WHERE id=1 AND COALESCE(alert_email,'')=''", body.Email)
			return err
		},
		func() error {
			return s.Store.SetSetting(store.SetupKey, store.Setup{Status: store.SetupRunning, Choices: c, Steps: []store.SetupStep{}})
		},
	} {
		if err := save(); err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
	}
	id := s.queueJob("panel.setup", map[string]any{})
	if id == 0 {
		before.Choices = c
		_ = s.Store.SetSetting(store.SetupKey, before)
		writeError(w, 500, "internal_error", "The setup could not be queued")
		return
	}
	_ = s.Store.Audit(user.ID, user.Username, "panel.setup", "server", "", map[string]any{"mode": c.Mode, "dns": c.DNS, "accountServers": c.AccountServers, "dnsServers": c.DNSServers, "hostname": c.Hostname, "adminAddresses": addresses, "ip": ownAddress(r)})
	writeJSON(w, 202, map[string]any{"jobId": id})
}

// hostAccountsHere: POST /api/nodes/{id}/hosting. A panel that was installed for the panel only gets mail,
// DNS, FTP and phpMyAdmin, and then takes accounts.
func (s *Server) hostAccountsHere(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	if sessionFrom(r) == nil { // it installs programs as root
		writeError(w, 403, "forbidden", "Sign in to the panel for this")
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid node")
		return
	}
	var local bool
	if s.Store.DB.QueryRow("SELECT is_local FROM nodes WHERE id=?", id).Scan(&local) != nil || !local || !s.Store.PanelOnly() {
		writeError(w, 409, "conflict", "Only the panel's own server, installed for the panel only, can get these services")
		return
	}
	setupMu.Lock()
	defer setupMu.Unlock()
	var active int
	if err := s.Store.DB.QueryRow("SELECT COUNT(*) FROM jobs WHERE type IN ('server.hosting','panel.setup') AND status IN ('queued','running')").Scan(&active); err != nil || active > 0 {
		writeError(w, 409, "busy", "The services are being installed already: see Jobs")
		return
	}
	job := s.queueJob("server.hosting", map[string]any{})
	if job == 0 {
		writeError(w, 500, "internal_error", "The installation could not be queued")
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "node.hosting", "node", "", map[string]any{"ip": clientIP(r)})
	writeJSON(w, 202, map[string]any{"jobId": job})
}

// installNodeWebmail: POST /api/nodes/{id}/webmail. Webmail and calendars on a server that takes accounts.
func (s *Server) installNodeWebmail(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	if sessionFrom(r) == nil { // it installs programs as root
		writeError(w, 403, "forbidden", "Sign in to the panel for this")
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid server")
		return
	}
	var name string
	if s.Store.DB.QueryRow("SELECT name FROM nodes WHERE id=? AND role NOT IN ('panel','dns') AND status='online'", id).Scan(&name) != nil {
		writeError(w, 409, "conflict", "Only a server for accounts that answers now can get webmail")
		return
	}
	setupMu.Lock()
	defer setupMu.Unlock()
	var active int
	if err := s.Store.DB.QueryRow("SELECT COUNT(*) FROM jobs WHERE type='node.webmail' AND JSON_VALUE(payload,'$.nodeId')=? AND status IN ('queued','running')", id).Scan(&active); err != nil || active > 0 {
		writeError(w, 409, "busy", "Webmail is being installed there already: see Jobs")
		return
	}
	job := s.queueJob("node.webmail", map[string]any{"nodeId": id})
	if job == 0 {
		writeError(w, 500, "internal_error", "The installation could not be queued")
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "node.webmail", "node", strconv.FormatInt(id, 10), map[string]any{"server": name, "ip": clientIP(r)})
	writeJSON(w, 202, map[string]any{"jobId": job})
}

// waitingAccounts are the servers for accounts named in the wizard or the installer that have no entry yet.
func (s *Server) waitingAccounts() []string {
	raw, _ := s.Store.Setting(store.PlannedAccountsKey, nil).([]any)
	out := []string{}
	for _, v := range raw {
		if text, ok := v.(string); ok {
			out = append(out, text)
		}
	}
	return out
}

// dropPlannedAccounts takes a server off that list: its command was made, or nobody wants it.
func (s *Server) dropPlannedAccounts(address string) error {
	planned := s.waitingAccounts()
	left := slices.DeleteFunc(slices.Clone(planned), func(p string) bool { return p == address })
	if len(left) == len(planned) {
		return nil
	}
	return s.Store.SetSetting(store.PlannedAccountsKey, left)
}

// panelHost is the panel's host name for links: OTONO_PUBLIC_URL, or, when that names the server by its
// address as the installer writes it, the name that got a certificate since.
func (s *Server) panelHost() string {
	u, err := url.Parse(s.Cfg.PublicURL)
	if err != nil {
		return ""
	}
	if net.ParseIP(u.Hostname()) != nil {
		if name, _ := s.Store.Setting(worker.PublicHostKey, "").(string); name != "" {
			return name
		}
	}
	return u.Hostname()
}
