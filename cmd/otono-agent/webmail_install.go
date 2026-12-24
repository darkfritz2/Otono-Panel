package main

import (
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"

	"otonopanel/v3/deploy"
)

// webmailInstall is the webmail.install operation: Roundcube, and Radicale for calendars and contacts, on a
// server that has mailboxes. It runs deploy/email-suite.sh, the same as on the panel's own server, and is safe to repeat.
func webmailInstall(payload map[string]any) (map[string]any, error) {
	if !fileExists(dovecotUsersFile) && !rpmInstalled("dovecot") {
		return nil, errors.New("this server has no mailboxes")
	}
	jobStep(payload, "installing webmail and calendars")
	if err := runDeployScript(payload, "email-suite.sh"); err != nil {
		return nil, err
	}
	notes := []string{}
	if csfActive() { // the scripts open the ports in firewalld only
		if err := csfOpenTCP(webmailPort, "5232"); err != nil {
			notes = append(notes, "CSF did not open the ports "+webmailPort+" and 5232: "+err.Error())
		}
	}
	webStackMu.Lock()
	err := ensureApache()
	if err == nil && nginxFront() {
		_, err = ensureNginxStack()
	}
	if err == nil && currentStack() == "openlitespeed" {
		err = refreshOLSTools()
	}
	if err == nil {
		err = reloadHTTPD() // Roundcube's package brings a config file of its own
	}
	webStackMu.Unlock()
	if err != nil {
		notes = append(notes, "The web server did not take the webmail pages: "+err.Error())
	}
	if !webmailPortLabelled() {
		notes = append(notes, "Webmail answers on port "+webmailPort+" after the next start of otono-agent")
	}
	if crt := "/etc/otono/ssl/" + hostCertFile + ".crt"; !unitActive("radicale") && fileExists(crt) {
		notes = append(notes, "Calendars were not installed: press Webmail and calendars again, or run deploy/radicale.sh on the server to see why")
	} else if !unitActive("radicale") {
		notes = append(notes, "Calendars wait for the certificate of this server's own name and follow by themselves")
	}
	return map[string]any{"notes": notes}, nil
}

// radicaleFollows installs the calendars once the server's own name has its certificate, where webmail
// was installed before that.
func radicaleFollows() {
	if !fileExists(roundcubeConf) || fileExists(radicaleUsers) {
		return
	}
	if err := runDeployScript(nil, "radicale.sh"); err != nil {
		log.Printf("calendars: %v", err)
	} else if csfActive() {
		if err := csfOpenTCP("5232"); err != nil {
			log.Printf("calendars: port 5232 in CSF: %v", err)
		}
	}
}

// runDeployScript runs a script of deploy/ that this program carries. In a unit of its own: the agent's
// sandbox does not let packages in.
func runDeployScript(payload map[string]any, name string) error {
	serverToolMu.Lock()
	defer serverToolMu.Unlock()
	dir, err := os.MkdirTemp("/var/lib/otono-agent", "deploy-") // 0700, root
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	for file, content := range map[string][]byte{"email-suite.sh": deploy.EmailSuite, "radicale.sh": deploy.Radicale} {
		if err := os.WriteFile(filepath.Join(dir, file), content, 0600); err != nil {
			return err
		}
	}
	step := func(format string, args ...any) { jobStep(payload, format, args...) }
	// The script restarts the agent at its end when somebody runs it by hand.
	if out, err := unitRun(30*time.Minute, step, []string{"--setenv=OTONO_FROM_AGENT=1", "--setenv=HOME=/root"}, "/bin/bash", filepath.Join(dir, name)); err != nil {
		return fmt.Errorf("%s: %s", name, lastLines(out, 4))
	}
	return nil
}
