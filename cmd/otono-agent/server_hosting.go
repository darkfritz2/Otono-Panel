package main

import (
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"
)

// hostingPorts are the ports that install.sh opens on a server with accounts. 30000-30100: PassivePortRange (ftp.go).
var hostingPorts = []string{"25", "465", "587", "993", "995", "21", "30000-30100"}

// serverHosting is the server.hosting operation: a server that was installed for the panel only gets
// what an account needs besides the web server (mailboxes, DNS, FTP, phpMyAdmin), as install.sh does
// with --all. Safe to repeat: it installs only what is missing.
func serverHosting(payload map[string]any) (map[string]any, error) {
	notes := []string{}
	install := func(names ...string) error {
		missing := []string{}
		for _, name := range names {
			if !rpmInstalled(name) {
				missing = append(missing, name)
			}
		}
		if len(missing) == 0 {
			return nil
		}
		jobStep(payload, "installing %s", strings.Join(missing, ", "))
		serverToolMu.Lock()
		defer serverToolMu.Unlock()
		if out, err := dnfChange(30*time.Minute, append([]string{"install", "-y"}, missing...)...); err != nil {
			return fmt.Errorf("dnf could not install %s: %s", strings.Join(missing, ", "), lastLines(out, 4))
		}
		return nil
	}
	packages, err := hostingPackages()
	if err != nil {
		return nil, err
	}
	if err := install(packages...); err != nil {
		return nil, err
	}
	if err := install("opendkim", "opendkim-tools", "phpMyAdmin"); err != nil {
		notes = append(notes, "DKIM signing or phpMyAdmin is missing: "+err.Error())
	}
	// The firewall before the services: what they open is closed until its rule is there.
	jobStep(payload, "opening the ports of mail and FTP")
	notes = append(notes, openHostingPorts()...)
	jobStep(payload, "starting mailboxes, DNS and FTP")
	if out, err := runFor(2*time.Minute, "systemctl", "enable", "--now", "named", "dovecot", "pure-ftpd"); err != nil {
		return nil, fmt.Errorf("a service did not start: %s", lastLines(out, 4))
	}
	// phpMyAdmin's pages and the services' certificates: at its start the agent found none of these programs.
	webStackMu.Lock()
	err = ensureApache()
	if err == nil && nginxFront() {
		_, err = ensureNginxStack()
	}
	webStackMu.Unlock()
	if err != nil {
		notes = append(notes, "The web server did not take phpMyAdmin's pages: "+err.Error())
	}
	if err := mailTLSSync(); err != nil {
		notes = append(notes, "Mail certificate: "+err.Error())
	}
	if err := ftpTLSSync(); err != nil {
		notes = append(notes, "FTP certificate: "+err.Error())
	}
	// Last: from here on install.sh treats this server as one with all services.
	raw, err := os.ReadFile(panelEnvFile)
	if err != nil {
		return nil, err
	}
	if err := writeKeepingOwner(panelEnvFile, []byte(allServicesEnv(string(raw)))); err != nil {
		return nil, err
	}
	return map[string]any{"notes": notes}, nil
}

var panelOnlyEnvRE = regexp.MustCompile(`(?m)^OTONO_PANEL_ONLY=.*\n?`)

// allServicesEnv is v3.env without the mark of a server for the panel only.
func allServicesEnv(env string) string {
	env = panelOnlyEnvRE.ReplaceAllString(env, "")
	if env != "" && !strings.HasSuffix(env, "\n") {
		env += "\n"
	}
	return env + "OTONO_PANEL_ONLY=0\n"
}

// hostingPackages are what install.sh gives a server with accounts beyond one for the panel only.
func hostingPackages() ([]string, error) {
	have, err := ownPackages("--panel-only")
	if err != nil {
		return nil, err
	}
	all, err := ownPackages("--all")
	return newPackages(have, all), err
}

func openHostingPorts() (notes []string) {
	if csfActive() {
		for _, port := range hostingPorts {
			if strings.Contains(port, "-") {
				notes = append(notes, "CSF: add "+strings.Replace(port, "-", ":", 1)+" to TCP_IN for FTP transfers")
			} else if err := firewallOpen(port+"/tcp", true); err != nil {
				notes = append(notes, "Port "+port+" was not opened: "+err.Error())
			}
		}
		return notes
	}
	if !unitActive("firewalld") {
		return []string{"No firewall runs here: no port was opened"}
	}
	// Now and after a reload. Without --reload: that would drop rules somebody added by hand for now.
	for _, where := range [][]string{nil, {"--permanent"}} {
		args := where
		for _, port := range hostingPorts {
			args = append(args, "--add-port="+port+"/tcp")
		}
		if out, err := runFor(time.Minute, "firewall-cmd", args...); err != nil {
			return []string{"The ports of mail and FTP were not opened: " + lastLines(out, 2)}
		}
	}
	return nil
}
