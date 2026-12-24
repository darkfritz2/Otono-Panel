package worker

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"otonopanel/v3/internal/store"
)

// PublicHostKey is the setting with the panel's own host name, once a CA has checked it.
const PublicHostKey = "panel.public_host"

// ValidServerName reports whether host is a full host name such as panel.example.com.
func ValidServerName(host string) bool { return len(host) <= 253 && serverNameRE.MatchString(host) }

// hostAccountsHere gives the panel's own server the services that accounts need, when it was installed for the panel only.
func (w *Worker) hostAccountsHere() (note string, err error) {
	var endpoint string
	if err := w.Store.ControlEndpoint(&endpoint); err != nil {
		return "", err
	}
	result, err := w.Agent.Call(endpoint, "server.hosting", map[string]any{})
	if err != nil {
		return "", err
	}
	// Only from "panel": a repeated run must not undo what the administrator chose since.
	if _, err := w.Store.DB.Exec("UPDATE nodes SET role='edge',new_accounts=1 WHERE is_local=1 AND role='panel'"); err != nil {
		return "", err
	}
	return strings.Join(anyStrings(result["notes"]), "; "), nil
}

// jobServerHosting is the button "Host accounts here too" on the Servers page.
func (w *Worker) jobServerHosting(j *job) {
	note, err := w.hostAccountsHere()
	if err != nil {
		j.fail(err.Error())
		return
	}
	j.finish("completed", note)
}

// jobNodeWebmail installs webmail and calendars on a server for accounts.
func (w *Worker) jobNodeWebmail(j *job) {
	var endpoint string
	if err := w.Store.DB.QueryRow("SELECT endpoint FROM nodes WHERE id=? AND status<>'joining'", j.payload.NodeID).Scan(&endpoint); err != nil {
		j.fail("this server is not in the panel any more")
		return
	}
	result, err := w.Agent.Call(endpoint, "webmail.install", map[string]any{})
	if err != nil {
		j.fail(err.Error())
		return
	}
	j.finish("completed", strings.Join(anyStrings(result["notes"]), "; "))
}

// jobPanelSetup does what was chosen in the setup wizard. Every step may run again after a failure.
func (w *Worker) jobPanelSetup(j *job) {
	setup, err := w.Store.LoadSetup()
	if err != nil {
		j.fail(err.Error())
		return
	}
	c := setup.Choices
	type step struct {
		label string
		run   func() (string, error)
	}
	steps := []step{}
	add := func(label string, run func() (string, error)) { steps = append(steps, step{label, run}) }
	control := func(op string, payload map[string]any) (map[string]any, error) {
		var endpoint string
		if err := w.Store.ControlEndpoint(&endpoint); err != nil {
			return nil, err
		}
		return w.Agent.Call(endpoint, op, payload)
	}
	if c.Hostname != "" {
		add("Host name "+c.Hostname, func() (string, error) {
			result, err := control("network.hostname", map[string]any{"hostname": c.Hostname})
			return strings.Join(anyStrings(result["notes"]), "; "), err
		})
	}
	if c.Mode == "all" {
		add("Mail, DNS, FTP and phpMyAdmin", w.hostAccountsHere)
	} else {
		add("Panel only", func() (string, error) {
			if len(c.AccountServers) == 0 {
				return "Add a server for the first account on the Servers page", nil
			}
			return fmt.Sprintf("Servers for accounts to connect: %d", len(c.AccountServers)), nil
		})
	}
	switch {
	case c.DNS == "separate":
		add("DNS on separate servers", func() (string, error) {
			return fmt.Sprintf("DNS servers to connect: %d", len(c.DNSServers)), w.Store.SetSetting(store.OpenDNSKey, false)
		})
	case c.Mode == "all":
		add("Name server answers on port 53", func() (string, error) {
			_, err := control("dns.public", map[string]any{})
			return "", err
		})
	default:
		add("DNS on the servers for accounts", func() (string, error) {
			return "Their name servers open as they connect", w.Store.SetSetting(store.OpenDNSKey, true)
		})
	}
	if c.Hostname != "" {
		add("Certificate for "+c.Hostname, func() (string, error) { return w.setupCertificate(c.Hostname, control) })
	}

	setup.Steps = []store.SetupStep{}
	for _, s := range steps {
		setup.Steps = append(setup.Steps, store.SetupStep{Label: s.label, Status: "waiting"})
	}
	save := func() error { return w.Store.SetSetting(store.SetupKey, setup) }
	for i, s := range steps {
		setup.Steps[i].Status = "running"
		err := save()
		note := ""
		if err == nil {
			j.log.step("%s", s.label)
			note, err = s.run()
		}
		setup.Steps[i].Status, setup.Steps[i].Note = "done", note
		if err != nil {
			setup.Steps[i].Status, setup.Steps[i].Note = "failed", err.Error()
			setup.Status = store.SetupFailed
			_ = save()
			j.fail(s.label + ": " + err.Error())
			return
		}
	}
	setup.Status = store.SetupDone
	if err := save(); err != nil {
		j.fail(err.Error())
		return
	}
	_ = w.Store.Audit(0, "system", "panel.setup.completed", "server", "", map[string]any{"mode": c.Mode, "dns": c.DNS})
	j.done()
}

// setupCertificate asks for the host name's certificate, when the name points at this server already. A CA
// limits failed checks, so otherwise it only says what is missing; that does not hold up the setup.
func (w *Worker) setupCertificate(host string, control func(string, map[string]any) (map[string]any, error)) (string, error) {
	info, err := control("network.info", map[string]any{})
	if err != nil {
		return "", err
	}
	own := []string{}
	list, _ := info["addresses"].([]any)
	for _, item := range list {
		m, _ := item.(map[string]any)
		if address, _ := m["address"].(string); PublicAddress(address) != "" {
			own = append(own, address)
		}
	}
	at := "this server's public address"
	if len(own) > 0 {
		at = own[0]
	}
	ips, err := lookupDNS(host)
	if err != nil || !slices.ContainsFunc(ips, func(ip string) bool { return slices.Contains(own, ip) }) {
		return fmt.Sprintf("Not yet: %s does not point at this server. Add a DNS record for it to %s, then press Panel certificate on the Servers page", host, at), nil
	}
	if queued, err := QueueHostnameCertificate(w.Store, 0); err != nil {
		return "", errors.New("the certificate could not be requested: " + err.Error())
	} else if !queued {
		return "On its way", nil
	}
	return "Requested from Let's Encrypt: the result shows under Jobs", nil
}
