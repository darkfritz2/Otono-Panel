// Linux accounts: create, suspend, limits, IP address, terminate.

package main

import (
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"otonopanel/v3/internal/layout"
)

// accountProvision creates an account in one call: the Linux user and home, then the
// first site and the DNS zone when the payload has them. When a later step fails, the
// earlier ones are removed again.
func accountProvision(payload map[string]any) (map[string]any, error) {
	username := str(payload, "username")
	domain := str(payload, "domain")
	home := str(payload, "homeDir")
	if !usernameRE.MatchString(username) || !domainRE.MatchString(domain) || reservedAccountNames[username] {
		return nil, errors.New("invalid account identity")
	}
	if !strings.HasPrefix(home, "/home/") && !strings.HasPrefix(home, "/home2/") && !strings.HasPrefix(home, "/srv/home/") {
		return nil, errors.New("invalid home directory")
	}
	steps := []string{}
	site, _ := payload["site"].(map[string]any)
	dns, _ := payload["dns"].(map[string]any)
	// userCreated is true when neither the Linux user nor the home existed before this
	// call. It decides whether a failed step removes the user and the home again.
	userCreated := false
	if _, err := user.Lookup(username); err != nil {
		if _, err := os.Stat(home); os.IsNotExist(err) {
			userCreated = true
		}
	}
	if _, err := accountCreate(payload); err != nil {
		if userCreated {
			cleanupAccount(username, home)
		}
		return nil, err
	}
	steps = append(steps, "linux-user", "home", "flat-config")

	// Only a site this call made is removed again. siteApply puts back one that was here before.
	undoSite := func() {}
	if !siteOnServer(domain) {
		undoSite = func() { cleanupSite(domain, username) }
	}
	if site != nil && str(site, "domain") != "" {
		site["account"] = username
		if _, err := siteApply(site); err != nil {
			undoSite()
			if userCreated {
				cleanupAccount(username, home)
			}
			return nil, fmt.Errorf("site step failed: %w", err)
		}
		steps = append(steps, "vhost")
	}
	if dns != nil && str(dns, "domain") != "" {
		dnsDomain := strings.ToLower(str(dns, "domain"))
		_, zoneErr := os.Stat(filepath.Join(zoneDir, dnsDomain+".zone"))
		if _, err := dnsApply(dns); err != nil {
			undoSite()
			// Only a zone this call created: an existing one keeps its DNSSEC keys.
			if os.IsNotExist(zoneErr) {
				cleanupDNS(dnsDomain)
			}
			if userCreated {
				cleanupAccount(username, home)
			}
			return nil, fmt.Errorf("dns step failed: %w", err)
		}
		steps = append(steps, "dns-zone")
	}
	return map[string]any{"username": username, "domain": domain, "steps": steps, "provisioned": true}, nil
}

// siteOnServer reports whether a web server configuration or a certificate of the domain is here.
func siteOnServer(domain string) bool {
	safe := strings.ReplaceAll(domain, ".", "_")
	return slices.ContainsFunc([]string{
		"/etc/nginx/conf.d/otono-" + safe + ".conf",
		"/etc/httpd/conf.d/otono-" + safe + ".conf",
		filepath.Join(olsVhosts, "otono-"+safe),
		filepath.Join("/etc/otono/ssl", domain+".crt"),
	}, fileExists)
}

// cleanupSite removes everything the web servers and PHP hold for one site: the NGINX
// and Apache configs, the certificate, the FPM pools and the OpenLiteSpeed vhost.
func cleanupSite(domain, username string) {
	safe := strings.ReplaceAll(domain, ".", "_")
	_ = os.Remove("/etc/nginx/conf.d/otono-" + safe + ".conf")
	_ = os.Remove("/etc/httpd/conf.d/otono-" + safe + ".conf")
	if domainRE.MatchString(domain) { // the site's certificate goes with it
		_ = os.Remove(filepath.Join("/etc/otono/ssl", domain+".crt"))
		_ = os.Remove(filepath.Join("/etc/otono/ssl", domain+".key"))
		_ = os.Remove(filepath.Join(acmeHTTPDir, domain))
		removeCSRKeys(domain)
		wafOffForget(domain)
	}
	_ = reloadNginx()
	_ = exec.Command("systemctl", "reload", httpdUnit()).Run()
	dropSuspendedPage(domain)
	// The folder stays, empty: other sites on the same document root may still use it.
	if _, err := lscacheEmpty(domain); err != nil {
		log.Printf("LiteSpeed cache of %s: %v", domain, err)
	}
	if usernameRE.MatchString(username) {
		removeSitePools(username+"-"+safe, "")
		_ = layout.Default().RemoveDomain(username, domain)
		// A site made for a name without a Linux user (a test site on the agent socket) left a
		// folder that holds nothing else. os.Remove takes only an empty one.
		if dir, err := layout.Default().AccountDir(username); err == nil && !linuxUserExists(username) {
			_ = os.Remove(dir)
		}
	}
	olsRemoveSites(func(site olsSite) bool { return site.Domain == domain })
}

// cleanupAccount undoes accountCreate: the Linux user, its home and its layout folder.
func cleanupAccount(username, home string) {
	_ = exec.Command("userdel", "-r", username).Run()
	// userdel may have failed (a process still runs): the folder then stays, or a retry would
	// take the user for a person's login (accountCreate).
	if _, err := user.Lookup(username); err != nil {
		if dir, err := layout.Default().AccountDir(username); err == nil {
			_ = os.RemoveAll(dir)
		}
	}
	_ = os.RemoveAll(home)
}

// accountCreate makes the Linux user (when the home does not exist yet), the standard
// folders, the placeholder page and the quota, and records the account in the layout.
func accountCreate(payload map[string]any) (map[string]any, error) {
	username := str(payload, "username")
	domain := str(payload, "domain")
	home := str(payload, "homeDir")
	if !usernameRE.MatchString(username) || reservedAccountNames[username] {
		return nil, errors.New("invalid username")
	}
	if !domainRE.MatchString(domain) {
		return nil, errors.New("invalid domain")
	}
	if !strings.HasPrefix(home, "/home/") && !strings.HasPrefix(home, "/home2/") && !strings.HasPrefix(home, "/srv/home/") {
		return nil, errors.New("home directory is outside managed roots")
	}
	// A clean path that ends with the username: no ".." and no other account's home.
	if filepath.Base(home) != username || filepath.Clean(home) != home {
		return nil, errors.New("home directory must end with the username")
	}
	// An existing Linux user must be a panel account with this home. Otherwise the panel
	// would take over a system user (vmail, sshd) or another person's home. The account's
	// folder in /etc/otono/accounts, which only root makes, tells it from a person's login
	// with a home of the same form.
	_, lookupErr := user.Lookup(username)
	if lookupErr == nil {
		if err := panelUserHome(username, home); err != nil || !panelAccount(username) {
			return nil, fmt.Errorf("the Linux user %s exists and is not a panel account with this home", username)
		}
	}
	// useradd only for a missing user. A panel user whose home is gone (a clean-up whose
	// userdel failed) gets the home back from the MkdirAll and chown below.
	if lookupErr != nil {
		args := []string{"-d", home, "-s", "/bin/bash", username}
		if _, err := os.Stat(home); os.IsNotExist(err) {
			args = append([]string{"-m"}, args...)
		}
		if err := exec.Command("useradd", args...).Run(); err != nil {
			return nil, fmt.Errorf("useradd: %w", err)
		}
		// Now, not with WriteAccount at the end: a retry after a step below failed must find
		// that this user is the panel's.
		dir, err := layout.Default().AccountDir(username)
		if err == nil {
			err = os.MkdirAll(dir, 0750)
		}
		if err != nil {
			return nil, fmt.Errorf("account folder: %w", err)
		}
	}
	if err := os.MkdirAll(home, 0750); err != nil {
		return nil, err
	}
	for dir, mode := range map[string]os.FileMode{"public_html": 0755, "logs": 0750, "tmp": 0750, ".ssh": 0700} {
		if err := accountFolder(home, dir, mode); err != nil {
			return nil, err
		}
	}
	if info, err := os.Stat("/etc/otono/skeleton"); err == nil && info.IsDir() {
		if out, err := exec.Command("rsync", "-a", "--ignore-existing", "/etc/otono/skeleton/", home+"/").CombinedOutput(); err != nil {
			return nil, fmt.Errorf("skeleton copy: %s", strings.TrimSpace(string(out)))
		}
	}
	if out, err := exec.Command("chown", "-R", username+":"+username, home).CombinedOutput(); err != nil {
		return nil, fmt.Errorf("home ownership: %s", strings.TrimSpace(string(out)))
	}
	openHome(home)
	index := filepath.Join(home, "public_html", "index.html")
	// O_EXCL: an existing file or link (the user's own index, or a link a copied site
	// brought) is left alone; root neither writes through nor chmods a link's target.
	if f, err := os.OpenFile(index, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644); err == nil {
		page := newSitePage(payload["newSitePage"], domain) // the administrator's or reseller's own
		if page == "" {
			page = "<!doctype html><html><head><title>" + domain + "</title></head><body><h1>" + domain + "</h1><p>Hosted by Otono Panel v3.</p></body></html>\n"
		}
		_, _ = f.WriteString(page)
		_ = f.Chmod(0644)
		_ = f.Close()
	}
	diskMB := intValue(payload, "diskMb", 0)
	if inodes := intValue(payload, "inodes", 0); diskMB > 0 || inodes > 0 {
		_, _ = changeQuota(username, home, diskMB, inodes)
	}
	if err := layout.Default().WriteAccount(layout.Account{
		Username: username, Domain: domain, Home: home, Status: "active",
		Package: str(payload, "package"), FeatureListID: int64(intValue(payload, "featureListId", 0)),
		DiskMB: int64(diskMB), BandwidthMB: int64(intValue(payload, "bandwidthMb", 0)),
		PHPVersion: str(payload, "phpVersion"), IPAddress: str(payload, "ipAddress"),
	}); err != nil {
		return nil, fmt.Errorf("write account layout: %w", err)
	}
	return map[string]any{"username": username, "home": home, "domain": domain, "created": true}, nil
}

// accountFolder makes home/name with mode. An existing home (a retried provision, a
// conversion's copy) is the user's, whose processes may run: a link there, or one swapped in
// meanwhile, must not make root chmod its target. Mkdir follows no link in the last part.
func accountFolder(home, name string, mode os.FileMode) error {
	path := filepath.Join(home, name)
	if err := os.Mkdir(path, mode); err != nil && !os.IsExist(err) {
		return err
	}
	dir, err := openDirNoFollow(home, path)
	if err != nil {
		return fmt.Errorf("%s is a link or not a folder; move it away first (%w)", path, err)
	}
	defer dir.Close()
	return dir.Chmod(mode)
}

// accountState suspends (active false) or unsuspends an account: the home is closed
// with mode 0 or opened again, and the password is locked or unlocked.
// suspendedAppsDir holds, per suspended account, the app units that ran when it was suspended.
const suspendedAppsDir = "/var/lib/otono/suspended-apps"

// renameSuspendedApps gives the list its account's new name, and the units in it theirs: without it
// the unsuspend after a rename starts none of the apps.
func renameSuspendedApps(dir, oldName, newName string) error {
	raw, err := os.ReadFile(filepath.Join(dir, oldName))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	units := strings.Fields(string(raw))
	for i, unit := range units {
		units[i] = renamedUnit(unit, oldName, newName)
	}
	if err := writeFileAtomic(filepath.Join(dir, newName), []byte(strings.Join(units, "\n")), 0600); err != nil {
		return err
	}
	return os.Remove(filepath.Join(dir, oldName))
}

func accountState(payload map[string]any, active bool) (map[string]any, error) {
	username := str(payload, "username")
	home := str(payload, "homeDir")
	if !usernameRE.MatchString(username) {
		return nil, errors.New("invalid account")
	}
	home, err := cleanManagedHome(home)
	if err != nil {
		return nil, err
	}
	if moveInProgress(username) {
		return nil, errors.New("the account is being moved; wait for the move to finish")
	}
	if !active {
		// First, so no mail meets the closed home; on failure nothing else has changed.
		if err := mailSuspend(username, stringList(payload["mailDomains"])); err != nil {
			return nil, fmt.Errorf("suspend mail: %w", err)
		}
		// Before the lock, so the socket cannot respawn it. On failure the socket stays
		// bound and the service refuses while the home is locked.
		if err := stopWebdisk(username); err != nil {
			log.Printf("suspend %s: %v", username, err)
		}
	}
	if active {
		openHome(home)
		_ = exec.Command("usermod", "-U", username).Run()
		// The apps the suspend stopped, not those the customer had stopped before it.
		stopped := filepath.Join(suspendedAppsDir, username)
		if raw, err := os.ReadFile(stopped); err == nil {
			for _, unit := range accountAppUnits(username) {
				if slices.Contains(strings.Fields(string(raw)), unit) {
					_, _ = startAppUnit(unit)
				}
			}
			_ = os.Remove(stopped)
		}
		if err := startWebdisk(username); err != nil {
			log.Printf("unsuspend %s: %v", username, err)
		}
		// The account's Redis, if it has one: the suspend disabled it and kept its files.
		if _, err := os.Stat(redisUnitPath(username)); err == nil {
			_, _ = runFor(60*time.Second, "systemctl", "enable", "--now", redisUnit(username))
		}
	} else {
		running := stopContainers(username) // the apps this suspend stops
		_ = os.Chmod(home, 0)
		_ = exec.Command("usermod", "-L", username).Run()
		// What already runs as the user would go on, and could open the home again: its apps
		// and every process end here, as for a move or a terminate.
		for _, unit := range accountAppUnits(username) {
			if appUnitUp(unit) {
				running = append(running, unit)
			}
			_, _ = runFor(60*time.Second, "systemctl", "stop", unit)
		}
		// Its Redis stops too: the kill below would only make systemd start it again. Disabled,
		// so neither a reboot nor the watchdog starts it; the unit file stays for the unsuspend.
		if _, err := os.Stat(redisUnitPath(username)); err == nil {
			_, _ = runFor(60*time.Second, "systemctl", "disable", "--now", redisUnit(username))
		}
		// A second suspend of a suspended account must not forget the first one's list.
		if _, err := os.Stat(filepath.Join(suspendedAppsDir, username)); err != nil && os.MkdirAll(suspendedAppsDir, 0700) == nil {
			// Whole or not at all: an empty list would leave every app stopped after the unsuspend.
			_ = writeFileAtomic(filepath.Join(suspendedAppsDir, username), []byte(strings.Join(running, "\n")), 0600)
		}
		if _, uid, err := panelUser(username); err == nil {
			_ = exec.Command("pkill", "-KILL", "-u", strconv.Itoa(uid)).Run()
		}
	}
	status := "suspended"
	result := map[string]any{"username": username}
	if active {
		status = "active"
		// After the home opened: the spooled mail goes into it. A failure fails the job (the
		// account is open; running unsuspend again finishes the mail part).
		if err := mailUnsuspend(username); err != nil {
			_ = layout.Default().UpdateStatus(username, status)
			return nil, fmt.Errorf("unsuspend mail: %w", err)
		}
	}
	_ = layout.Default().UpdateStatus(username, status)
	result["status"] = status
	return result, nil
}

// setQuota applies the disk (MB) and inode limits on /home; 0 means unlimited. The
// M suffix matters: setquota counts bare block numbers in KiB.
// setQuota sets the user quota on the filesystem that holds home (/home or /home2).
func setQuota(username, home string, diskMB, inodes int) (string, error) {
	disk := strconv.Itoa(diskMB) + "M"
	if diskMB <= 0 {
		disk = "0"
	}
	out, err := exec.Command("setquota", "-u", username, disk, disk, strconv.Itoa(inodes), strconv.Itoa(inodes), quotaMount(home)).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// quotaMount is the mount point of the filesystem a path lives on.
func quotaMount(path string) string {
	if out, err := exec.Command("findmnt", "-no", "TARGET", "-T", path).Output(); err == nil && strings.TrimSpace(string(out)) != "" {
		return strings.TrimSpace(string(out))
	}
	return "/home"
}

// accountLimits applies the disk and inode quota and records the package limits in the layout.
func accountLimits(payload map[string]any) (map[string]any, error) {
	username := str(payload, "username")
	home := str(payload, "homeDir")
	if !usernameRE.MatchString(username) || (!strings.HasPrefix(home, "/home/") && !strings.HasPrefix(home, "/home2/")) {
		return nil, errors.New("invalid account")
	}
	diskMB := intValue(payload, "diskMb", 0)
	bandwidthMB := intValue(payload, "bandwidthMb", 0)
	if diskMB < 0 || bandwidthMB < 0 {
		return nil, errors.New("limits cannot be negative")
	}
	quotaEnforced := true
	quotaWarning := ""
	inodes := intValue(payload, "inodes", 0)
	if inodes < 0 {
		return nil, errors.New("limits cannot be negative")
	}
	if warning, err := changeQuota(username, home, diskMB, inodes); err != nil {
		quotaEnforced = false
		quotaWarning = warning
	}
	if err := layout.Default().UpdateLimits(username, int64(diskMB), int64(bandwidthMB), str(payload, "package")); err != nil {
		return nil, err
	}
	return map[string]any{"username": username, "diskMb": diskMB, "bandwidthMb": bandwidthMB, "quotaEnforced": quotaEnforced, "quotaWarning": quotaWarning}, nil
}

// accountIP moves a site to another IP address: DNS and the layout record it. The configs
// listen on every address (apacheBoundRE in webstack.go); their listen lines are rewritten
// to that form, for configs an older build bound to an address.
func accountIP(payload map[string]any) (map[string]any, error) {
	username := str(payload, "username")
	domain := strings.ToLower(str(payload, "domain"))
	ipText := str(payload, "ipAddress")
	if !usernameRE.MatchString(username) || !domainRE.MatchString(domain) {
		return nil, errors.New("invalid account")
	}
	addr, err := netip.ParseAddr(ipText)
	if err != nil {
		return nil, errors.New("invalid IP address")
	}
	host := addr.String()
	safe := strings.ReplaceAll(domain, ".", "_")
	if currentStack() == "openlitespeed" {
		// OpenLiteSpeed serves every site on all addresses (name-based): only the layout records the IP.
		if err := layout.Default().UpdateIP(username, host); err != nil {
			return nil, err
		}
		return map[string]any{"username": username, "domain": domain, "ipAddress": host}, nil
	}
	if !nginxFront() {
		// Configs listen on every address (apacheBoundRE in webstack.go): this only puts back * in a config
		// an older build bound to an address.
		if err := apacheSiteIP(domain, "*"); err != nil {
			return nil, err
		}
		if err := layout.Default().UpdateIP(username, host); err != nil {
			return nil, err
		}
		return map[string]any{"username": username, "domain": domain, "ipAddress": host}, nil
	}
	configPath := "/etc/nginx/conf.d/otono-" + safe + ".conf"
	original, err := os.ReadFile(configPath)
	if err != nil {
		return nil, fmt.Errorf("site config: %w", err)
	}
	config := string(original)
	listenRE := regexp.MustCompile(`(?m)^\s*listen\s+[^;]+;`)
	changed := false
	config = listenRE.ReplaceAllStringFunc(config, func(line string) string {
		changed = true
		wild := ""
		if addr.Is6() {
			wild = "[::]:" // a plain "listen 80" is IPv4 only in NGINX
		}
		if strings.Contains(line, "443") {
			return "    listen " + wild + "443 ssl;"
		}
		return "    listen " + wild + "80;"
	})
	if !changed {
		return nil, errors.New("site config has no listen directive")
	}
	if err := writeFileSynced(configPath, []byte(config), 0644); err != nil {
		return nil, err
	}
	if out, err := exec.Command("nginx", "-t").CombinedOutput(); err != nil {
		_ = os.WriteFile(configPath, original, 0644)
		return nil, fmt.Errorf("nginx test: %s", strings.TrimSpace(string(out)))
	}
	if err := reloadNginx(); err != nil {
		_ = os.WriteFile(configPath, original, 0644)
		return nil, fmt.Errorf("nginx reload: %w", err)
	}
	if err := layout.Default().UpdateIP(username, host); err != nil {
		return nil, err
	}
	return map[string]any{"username": username, "domain": domain, "ipAddress": host}, nil
}

// setHomeAside moves a home to .otono-kept on the same disk, a folder only root can enter,
// and returns the new path. "" when there is no home to keep.
func setHomeAside(username, home string) (string, error) {
	info, err := os.Lstat(home)
	parent := filepath.Join(filepath.Dir(home), ".otono-kept")
	if os.IsNotExist(err) {
		// An earlier run that was cut off moved it already: that folder is the kept home.
		moved, _ := filepath.Glob(filepath.Join(parent, username+"-[0-9]*Z"))
		if len(moved) == 0 {
			return "", nil
		}
		return moved[len(moved)-1], nil
	}
	if err != nil {
		return "", err
	}
	if !info.IsDir() {
		return "", errors.New("the home is not a folder")
	}
	if err := os.Mkdir(parent, 0700); err != nil && !os.IsExist(err) {
		return "", err
	}
	if err := os.Chmod(parent, 0700); err != nil {
		return "", err
	}
	kept := filepath.Join(parent, username+"-"+time.Now().UTC().Format("20060102T150405Z"))
	return kept, os.Rename(home, kept)
}

// accountTerminate stops everything that runs as the user, deletes the
// user and home, and removes the account's sites and DNS zones.
func accountTerminate(payload map[string]any) (map[string]any, error) {
	username := str(payload, "username")
	home := str(payload, "homeDir")
	domain := str(payload, "domain")
	if moveInProgress(username) {
		return nil, errors.New("the account is being moved; wait for the move to finish")
	}
	if !usernameRE.MatchString(username) {
		return nil, errors.New("invalid account")
	}
	// A later account of the same name must not find this one's list of stopped apps.
	_ = os.Remove(filepath.Join(suspendedAppsDir, username))
	// /home/<user> or /home2/<user>: an account may have moved to the second disk.
	home, err := cleanManagedHome(home)
	if err != nil {
		return nil, errors.New("invalid account home")
	}
	account, _ := user.Lookup(username)
	if account != nil {
		// Only a panel account: a regular uid whose passwd home is the account home
		// (vmail, nobody or a login user adopted under another home are refused).
		uid, err := strconv.Atoi(account.Uid)
		// A person's login can have a home of the same form: the account's folder tells them apart.
		if err != nil || uid < 1000 || uid > 60000 || filepath.Clean(account.HomeDir) != home || !panelAccount(username) {
			return nil, errors.New("refusing to terminate a user that is not this panel account")
		}
	}
	// No archive of the home: the account's scheduled backups stay (retention removes
	// them) and are what a restore uses.
	_ = os.RemoveAll(resticStage(username)) // a crashed backup's dumps and keys
	// Everything that starts processes as the user goes first: Restart=on-failure app units
	// and FPM pools (the FPM master immediately replaces a killed pool worker).
	removeAccountApps(username)
	removeAccountRedis(username)
	_ = removeWebdisk(username)
	removeAccountPools(username)
	if account != nil {
		if uid, err := strconv.Atoi(account.Uid); err == nil {
			removeAccountResources(uid)
		}
	}
	jailShellRemove(username, home) // unmount the jail before the home goes
	if _, err := isolationDisable(map[string]any{"username": username, "homeDir": home}); err != nil {
		log.Printf("terminate %s: SSH jail: %v", username, err) // the home still goes; the error names what is left
	}
	olsRemoveSites(func(site olsSite) bool { return site.User == username })
	kept := ""
	if keep, _ := payload["keepHome"].(bool); keep {
		if account != nil { // nothing may write while the home moves
			_ = exec.Command("pkill", "-KILL", "-u", account.Uid).Run()
		}
		if kept, err = setHomeAside(username, home); err != nil {
			return nil, fmt.Errorf("keep the home: %w (the user and the home are still there)", err)
		}
		if kept != "" {
			// Before the user goes: the next account with this uid must not own these files or
			// have them in its quota, also when this run is cut off.
			if out, err := runFor(2*time.Hour, "chown", "-R", "-h", "root:root", "--", kept); err != nil {
				return nil, fmt.Errorf("the home is now %s, but its owner could not be changed: %s; run terminate again", kept, lastLines(out, 2))
			}
		}
	}
	// userdel refuses while the user still runs anything (idle lsphp workers, cron, shells).
	// A shell, cron job or late lsphp worker can still appear: retry a few times.
	for attempt := 1; ; attempt++ {
		if account != nil {
			_ = exec.Command("pkill", "-KILL", "-u", account.Uid).Run()
			time.Sleep(time.Second)
			// Before the user goes, because a terminate that is run again finds no uid; also when the
			// containers were deleted before.
			if uid, err := strconv.Atoi(account.Uid); err == nil {
				removeContainerRun(uid)
			}
		}
		args := []string{"-r", username}
		if attempt == 5 {
			// Its pools and apps are gone by now, so stopping here would leave dead sites:
			// the last attempt goes ahead although a process survived.
			args = []string{"-f", "-r", username}
		}
		out, err := exec.Command("userdel", args...).CombinedOutput()
		if err == nil || account == nil {
			break
		}
		if _, lookupErr := user.Lookup(username); lookupErr != nil {
			// userdel removed the passwd entry but failed on the home: finish that part here.
			if info, statErr := os.Lstat(home); statErr == nil && info.IsDir() {
				_ = os.RemoveAll(home)
			}
			break
		}
		if attempt == 5 {
			if kept != "" {
				return nil, fmt.Errorf("userdel %s: %s (the home is kept in %s; run terminate again)", username, strings.TrimSpace(string(out)), kept)
			}
			return nil, fmt.Errorf("userdel %s: %s", username, strings.TrimSpace(string(out)))
		}
	}
	forgetLiftedQuota(username)
	if account != nil { // a forced userdel: the uid will be used again
		_ = exec.Command("pkill", "-KILL", "-u", account.Uid).Run()
		quarantineForget(account.Uid)
	}
	// Addon, subdomain, alias and redirect sites have their own web server files.
	extra, _ := payload["domains"].([]any)
	for _, item := range extra {
		if site, _ := item.(string); domainRE.MatchString(site) && site != domain {
			cleanupSite(site, username)
		}
	}
	zones, _ := payload["zones"].([]any)
	for _, item := range zones {
		if zone, _ := item.(string); domainRE.MatchString(zone) && zone != domain {
			cleanupDNS(zone)
		}
	}
	if domain != "" {
		cleanupSite(domain, username)
		if keep, _ := payload["keepZone"].(bool); !keep {
			cleanupDNS(domain)
		}
	}
	// userdel leaves the crontab: the next account of this name would run its jobs.
	if err := os.Remove(filepath.Join("/var/spool/cron", username)); err != nil && !os.IsNotExist(err) {
		log.Printf("terminate %s: crontab: %v", username, err)
	}
	dropped := mailSuspendForget(username) // its domains may be reused; mail kept while suspended goes
	forgetSuspendAliases()
	heldOut := outholdForget(username)
	forgetSendLimit(username)
	// The account's folder is what tells a panel account from a person's login (panelAccount),
	// and a new account of this name must not find the old site records: it goes with the user.
	// Only on "no such user": a lookup that failed for another reason says nothing.
	var unknown user.UnknownUserError
	if _, err := user.Lookup(username); !errors.As(err, &unknown) {
		_ = layout.Default().UpdateStatus(username, "terminated")
	} else if err := layout.Default().RemoveAccount(username); err != nil {
		log.Printf("terminate %s: account folder: %v", username, err)
	}
	result := map[string]any{"username": username, "terminated": true}
	if kept != "" {
		result["keptHome"] = kept
	}
	if dropped > 0 {
		result["droppedSuspendedMail"] = dropped
	}
	if heldOut > 0 {
		result["droppedHeldOutgoingMail"] = heldOut
	}
	if _, err := os.Lstat(home); err == nil {
		// e.g. an immutable file: the account is gone but the admin must remove this by hand.
		result["warning"] = "home directory " + home + " could not be removed completely"
		log.Printf("terminate %s: %s", username, result["warning"])
	}
	return result, nil
}
