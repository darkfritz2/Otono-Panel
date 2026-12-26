package main

// App services: a Node, Python or Ruby app of an account runs as a systemd unit, as the
// account user and inside the account's slice. Also the one-step WordPress installer.

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// appNameRE: an app name becomes part of a systemd unit name.
var appNameRE = regexp.MustCompile(`^[a-z][a-z0-9-]{1,40}$`)

// appRootRE: an app folder goes into a unit file, so only plain path characters.
var appRootRE = regexp.MustCompile(`^[A-Za-z0-9._/-]{1,200}$`)

// appUnitOwnedBy refuses a unit file that belongs to another user: unit names can collide
// (bob + app x-web and bob_x + app web both give otono-app-bob-x-web).
func appUnitOwnedBy(unit, username string) error {
	raw, err := os.ReadFile("/etc/systemd/system/" + unit + ".service")
	if err != nil {
		return nil
	} // no unit yet
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "User=") && strings.TrimPrefix(line, "User=") != username {
			return errors.New("app name is taken by another account")
		}
	}
	return nil
}

// appUnitName is the unit name of an app; "_" in the username becomes "-". Two accounts
// can get the same name: see appUnitOwnedBy.
func appUnitName(username, name string) string {
	return "otono-app-" + strings.ReplaceAll(username, "_", "-") + "-" + name
}

// App ports are opened publicly in the firewall, so they come from a range no system
// service uses (8008 Apache, 8088 OpenLiteSpeed, 3306, 7443 agent stay closed).
const appPortMin, appPortMax = 30000, 32767

var appPortRE = regexp.MustCompile(`(?m)^Environment=PORT=([0-9]+)$`)

// closeAppPort closes an app port unless another app unit still uses it.
func closeAppPort(unitText string) {
	m := appPortRE.FindStringSubmatch(unitText)
	if m == nil {
		return
	}
	port, err := strconv.Atoi(m[1])
	if err != nil || port < appPortMin || port > appPortMax {
		return
	}
	others, _ := filepath.Glob("/etc/systemd/system/otono-app-*.service")
	for _, path := range others {
		if raw, err := os.ReadFile(path); err == nil && appPortRE.FindStringSubmatch(string(raw)) != nil && appPortRE.FindStringSubmatch(string(raw))[1] == m[1] {
			return
		}
	}
	_ = firewallOpen(m[1]+"/tcp", false)
}

// appDeploy writes the unit of an app, starts it and opens its port. The command is the
// user's own and runs as the user; every other value is checked before it goes into the unit.
func appDeploy(payload map[string]any) (map[string]any, error) {
	username := str(payload, "username")
	home, err := cleanManagedHome(str(payload, "homeDir"))
	if err != nil {
		return nil, err
	}
	name := strings.ToLower(str(payload, "name"))
	runtime := strings.ToLower(str(payload, "runtime"))
	command := str(payload, "command")
	port := intValue(payload, "port", 0)
	root := strings.TrimSpace(str(payload, "appRoot"))
	if root == "" {
		root = "apps/" + name
	}
	if !usernameRE.MatchString(username) {
		return nil, errors.New("invalid username")
	}
	if err := panelUserHome(username, home); err != nil {
		return nil, err
	}
	if !appNameRE.MatchString(name) {
		return nil, errors.New("invalid app name")
	}
	// The root goes into the unit file: a newline would add directives (User=root).
	if !appRootRE.MatchString(root) {
		return nil, errors.New("invalid app root")
	}
	if runtime != "node" && runtime != "python" && runtime != "ruby" {
		return nil, errors.New("runtime must be node, python or ruby")
	}
	if runtime == "ruby" {
		if err := ensureTool("/usr/bin/bundle", "ruby", "rubygem-bundler"); err != nil {
			return nil, err
		}
	}
	if port < appPortMin || port > appPortMax {
		return nil, fmt.Errorf("port must be %d..%d", appPortMin, appPortMax)
	}
	if command == "" || len(command) > 1000 || strings.ContainsAny(command, "\r\n") {
		return nil, errors.New("invalid command")
	}
	if strings.HasPrefix(root, "/") || strings.Contains(root, "..") {
		return nil, errors.New("invalid app root")
	}
	abs := filepath.Join(home, filepath.Clean(root))
	if abs != home && !strings.HasPrefix(abs, home+string(os.PathSeparator)) {
		return nil, errors.New("app root escapes home")
	}
	// Created as the user: a root mkdir/chown would follow a symlink the user planted.
	if out, err := userRun(username, home, 30*time.Second, "", nil, "/usr/bin/mkdir", "-p", "--", abs); err != nil {
		return nil, fmt.Errorf("app folder: %s", strings.TrimSpace(out))
	}
	unit := appUnitName(username, name)
	if err := appUnitOwnedBy(unit, username); err != nil {
		return nil, err
	}
	// A login shell: the app gets the environment of the user's profile.
	// systemd reads % and $ in ExecStart itself: doubled, they reach the shell as written.
	execLine := "/bin/sh -lc " + strings.NewReplacer("%", "%%", "$", "$$").Replace(shellQuote(command))
	// On a domain the web server brings the visitors: the port stays closed (app_site.go).
	onDomain := str(payload, "domain") != ""
	host := ""
	if onDomain {
		host = "Environment=HOST=127.0.0.1\n"
	}
	// The app runs in the account's user slice, so the package's CPU, memory and process limits apply.
	account, err := user.Lookup(username)
	if err != nil {
		return nil, err
	}
	service := fmt.Sprintf(`[Unit]
Description=Otono %s app %s
After=network.target
[Service]
Slice=user-`+account.Uid+`.slice
User=%s
Group=%s
WorkingDirectory=%s
Environment=PORT=%d
%sExecStart=%s
Restart=on-failure
RestartSec=3
[Install]
WantedBy=multi-user.target
`, runtime, name, username, username, abs, port, host, execLine)
	unitPath := "/etc/systemd/system/" + unit + ".service"
	if err := writeFileSynced(unitPath, []byte(service), 0644); err != nil {
		return nil, err
	}
	if out, err := exec.Command("systemctl", "daemon-reload").CombinedOutput(); err != nil {
		return nil, fmt.Errorf("daemon-reload: %s", strings.TrimSpace(string(out)))
	}
	if out, err := exec.Command("systemctl", "enable", unit).CombinedOutput(); err != nil {
		return nil, fmt.Errorf("enable app: %s", strings.TrimSpace(string(out)))
	}
	// restart: a deploy of a running app brings it the new settings.
	if out, err := exec.Command("systemctl", "restart", unit).CombinedOutput(); err != nil {
		return nil, fmt.Errorf("start app: %s", strings.TrimSpace(string(out)))
	}
	_ = firewallOpen(strconv.Itoa(port)+"/tcp", !onDomain)
	return map[string]any{"name": name, "unit": unit, "port": port, "runtime": runtime, "appRoot": strings.TrimPrefix(abs, home+"/"), "active": true}, nil
}

// appControl starts, stops, restarts or deletes an app unit of the account.
func appControl(payload map[string]any) (map[string]any, error) {
	username := str(payload, "username")
	name := strings.ToLower(str(payload, "name"))
	action := strings.ToLower(str(payload, "action"))
	if !usernameRE.MatchString(username) {
		return nil, errors.New("invalid username")
	}
	if !appNameRE.MatchString(name) {
		return nil, errors.New("invalid app name")
	}
	unit := appUnitName(username, name)
	if err := appUnitOwnedBy(unit, username); err != nil {
		return nil, err
	}
	switch action {
	case "status": // the convert job checks a moved app stays up (worker convert.go)
		out, _ := exec.Command("systemctl", "is-active", unit).Output()
		listening := false
		if raw, err := os.ReadFile("/etc/systemd/system/" + unit + ".service"); err == nil {
			if m := appPortRE.FindStringSubmatch(string(raw)); m != nil {
				if c, err := net.DialTimeout("tcp", "127.0.0.1:"+m[1], 2*time.Second); err == nil {
					_ = c.Close()
					listening = true
				}
			}
		}
		return map[string]any{"unit": unit, "active": strings.TrimSpace(string(out)) == "active", "listening": listening}, nil
	case "start", "stop", "restart":
		if out, err := exec.Command("systemctl", action, unit).CombinedOutput(); err != nil {
			return nil, errors.New(strings.TrimSpace(string(out)))
		}
		return map[string]any{"unit": unit, "action": action}, nil
	case "delete":
		unitPath := "/etc/systemd/system/" + unit + ".service"
		raw, _ := os.ReadFile(unitPath)
		_ = exec.Command("systemctl", "disable", "--now", unit).Run()
		if err := os.Remove(unitPath); err != nil && !os.IsNotExist(err) {
			return nil, err
		}
		_ = exec.Command("systemctl", "daemon-reload").Run()
		closeAppPort(string(raw))
		return map[string]any{"unit": unit, "deleted": true}, nil
	default:
		return nil, errors.New("invalid app action")
	}
}

// removeAccountApps stops and deletes every app unit that runs as username. The unit
// name alone is ambiguous (bob and bob_x both start otono-app-bob-), so User= decides.
func removeAccountApps(username string) {
	units, _ := filepath.Glob("/etc/systemd/system/otono-app-" + strings.ReplaceAll(username, "_", "-") + "-*.service")
	removed := false
	for _, path := range units {
		raw, err := os.ReadFile(path)
		if err != nil || !strings.Contains(string(raw), "\nUser="+username+"\n") {
			continue
		}
		unit := strings.TrimSuffix(filepath.Base(path), ".service")
		_ = exec.Command("systemctl", "disable", "--now", unit).Run()
		clearFailed(unit)
		if os.Remove(path) == nil {
			removed = true
			closeAppPort(string(raw))
			removeContainerFiles(string(raw))
			if m := containerUIDRE.FindStringSubmatch(string(raw)); m != nil {
				uid, _ := strconv.Atoi(m[1])
				removeContainerRun(uid)
			}
		}
	}
	if removed {
		_ = exec.Command("systemctl", "daemon-reload").Run()
	}
}

// shellQuote wraps value in single quotes for /bin/sh.
func shellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'"
}

// wordpressInstall downloads WordPress with wp-cli as the account user, creates its
// database and runs the install.
func wordpressInstall(payload map[string]any) (map[string]any, error) {
	username := str(payload, "username")
	home, err := cleanManagedHome(str(payload, "homeDir"))
	if err != nil {
		return nil, err
	}
	domain := strings.ToLower(str(payload, "domain"))
	rel := strings.TrimSpace(str(payload, "path"))
	if rel == "" {
		rel = "public_html/wp"
	}
	if strings.HasPrefix(rel, "/") || strings.Contains(rel, "..") {
		return nil, errors.New("invalid WordPress path")
	}
	if !domainRE.MatchString(domain) {
		return nil, errors.New("invalid domain")
	}
	abs := filepath.Join(home, filepath.Clean(rel))
	if !strings.HasPrefix(abs, home+string(os.PathSeparator)) {
		return nil, errors.New("path escapes home")
	}
	title := str(payload, "title")
	if title == "" {
		title = "WordPress"
	}
	adminUser := str(payload, "adminUser")
	if adminUser == "" {
		adminUser = "admin"
	}
	adminPass := str(payload, "adminPassword")
	adminEmail := str(payload, "adminEmail")
	if adminEmail == "" {
		adminEmail = "admin@" + domain
	}
	if len(adminPass) < 8 {
		return nil, errors.New("WordPress admin password must be at least 8 characters")
	}
	if err := panelUserHome(username, home); err != nil {
		return nil, err
	}
	unlock, err := lockAccount(username)
	if err != nil {
		return nil, err
	}
	defer unlock()
	if out, err := userRun(username, home, 30*time.Second, "", nil, "/usr/bin/mkdir", "-p", "--", abs); err != nil {
		return nil, fmt.Errorf("wordpress folder: %s", strings.TrimSpace(out))
	}
	dbName, dbUser, password, err := createAppDatabase(username, "wp")
	if err != nil {
		return nil, fmt.Errorf("wordpress %w", err)
	}
	installed := false
	// A failed install drops its database again; the files stay for the user to look at.
	defer func() {
		if !installed {
			dropAppDatabase(dbName)
		}
	}()
	// Passwords go on stdin (wp-cli --prompt), never in a command line other users can read.
	wp := func(stdin string, args ...string) error {
		out, err := userRun(username, home, 3*time.Minute, stdin, []string{"WP_CLI_CACHE_DIR=" + filepath.Join(home, ".wp-cli-cache")}, append([]string{wpBinary}, args...)...)
		if err != nil {
			return fmt.Errorf("wp %s %s: %s", args[0], args[1], lastLines(out, 2))
		}
		return nil
	}
	if err := wp("", "core", "download", "--path="+abs, "--force"); err != nil {
		return nil, err
	}
	dbServer, err := serverOf(dbName)
	if err != nil {
		return nil, err
	}
	// --skip-check: the check is a client of wp-cli's own, which knows nothing of the server's CA.
	if err := wp(password+"\n", "config", "create", "--path="+abs, "--dbname="+dbName, "--dbuser="+dbUser, "--dbhost="+dbServer.appHost(), "--force", "--skip-check", "--prompt=dbpass"); err != nil {
		return nil, err
	}
	if dbServer != nil {
		if err := wpDatabaseTLS(dbServer, func(args ...string) error { return wp("", append(args, "--path="+abs)...) }); err != nil {
			return nil, err
		}
	}
	url := strings.TrimSuffix(siteURL("http", domain, home, abs), "/")
	if err := wp(adminPass+"\n", "core", "install", "--path="+abs, "--url="+url, "--title="+title, "--admin_user="+adminUser, "--admin_email="+adminEmail, "--skip-email", "--prompt=admin_password"); err != nil {
		return nil, err
	}
	if err := webReadable(username, home, abs); err != nil {
		return nil, fmt.Errorf("wordpress permissions: %w", err)
	}
	installed = true
	return map[string]any{"path": rel, "url": url, "dbName": dbName, "dbUser": dbUser, "installed": true}, nil
}
