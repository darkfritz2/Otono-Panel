// Pure-FTPd logins and settings.

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// pureFTPConfig renders pure-ftpd.conf; empty settings get defaults.
func pureFTPConfig(settings map[string]string) string {
	maxClients := settings["maxClients"]
	if maxClients == "" {
		maxClients = "50"
	}
	maxPerIP := settings["maxPerIP"]
	if maxPerIP == "" {
		maxPerIP = "8"
	}
	passiveMin := settings["passiveMin"]
	if passiveMin == "" {
		passiveMin = "30000"
	}
	passiveMax := settings["passiveMax"]
	if passiveMax == "" {
		passiveMax = "30100"
	}
	banner := settings["banner"]
	if banner == "" {
		banner = "Otono Panel FTP"
	}
	return fmt.Sprintf(`# Otono Panel v3 Pure-FTPd configuration
PureDB /etc/pure-ftpd/pureftpd.pdb
ChrootEveryone yes
NoAnonymous yes
Daemonize yes
MaxClientsNumber %s
MaxClientsPerIP %s
PassivePortRange %s %s
`, maxClients, maxPerIP, passiveMin, passiveMax)
}

// ensurePureFTP writes the Pure-FTPd config and makes sure the password file exists (0600).
func ensurePureFTP(settings map[string]string) error {
	if err := os.MkdirAll("/etc/pure-ftpd", 0755); err != nil {
		return err
	}
	if err := os.WriteFile("/etc/pure-ftpd/pure-ftpd.conf", []byte(pureFTPConfig(settings)), 0644); err != nil {
		return err
	}
	_ = exec.Command("touch", "/etc/pure-ftpd/pureftpd.passwd").Run()
	_ = exec.Command("chmod", "0600", "/etc/pure-ftpd/pureftpd.passwd").Run()
	return nil
}

// purePWDB rebuilds the PureDB file that Pure-FTPd reads from the password file.
func purePWDB() error {
	out, err := exec.Command("pure-pw", "mkdb", "/etc/pure-ftpd/pureftpd.pdb", "-f", "/etc/pure-ftpd/pureftpd.passwd").CombinedOutput()
	if err != nil {
		return fmt.Errorf("pure-pw mkdb: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

// ftpCreate adds a virtual FTP login (or sets its password). The login maps to the
// account's uid and gid and is locked into a folder inside the account home.
// ftpLoginHome checks an FTP login's folder: the account home or a folder in it
// (login@domain users get one). cleanManagedHome takes only /home/<user>, so the folder is
// checked against the account home here. No ":" or newline: the folder is a field of the
// Pure-FTPd password file. An empty accountHome means the folder is the account home.
func ftpLoginHome(rawHome, rawAccountHome string) (home, accountHome string, err error) {
	if rawAccountHome == "" {
		rawAccountHome = rawHome
	}
	if accountHome, err = cleanManagedHome(rawAccountHome); err != nil {
		return "", "", errors.New("invalid account home")
	}
	home = filepath.Clean(rawHome)
	if strings.ContainsAny(rawHome, ":\r\n\x00\\") || strings.Contains(rawHome, "..") || (home != accountHome && !strings.HasPrefix(home, accountHome+"/")) {
		return "", "", errors.New("invalid FTP home")
	}
	return home, accountHome, nil
}

func ftpCreate(payload map[string]any) (map[string]any, error) {
	username := str(payload, "username")
	password := str(payload, "password")
	// systemUser owns the files; username is the FTP login (the Linux user, or login@domain).
	systemUser := str(payload, "systemUser")
	if systemUser == "" {
		systemUser = username
	}
	home, accountHome, err := ftpLoginHome(str(payload, "homeDir"), str(payload, "accountHome"))
	if err != nil {
		return nil, err
	}
	// A bad hash is refused before pure-pw writes anything.
	if hash := str(payload, "passwordHash"); hash != "" && !validFTPHash(hash) {
		return nil, errors.New("invalid FTP password hash")
	}
	if !usernameRE.MatchString(systemUser) || !(usernameRE.MatchString(username) || ftpVirtualRE.MatchString(username)) {
		return nil, errors.New("invalid FTP account")
	}
	if home != accountHome && !strings.HasPrefix(home, accountHome+"/") {
		return nil, errors.New("FTP home escapes the account home")
	}
	if len(password) < 12 || strings.ContainsAny(password, ":\r\n") {
		return nil, errors.New("invalid FTP password")
	}
	uidOut, err := exec.Command("id", "-u", systemUser).Output()
	if err != nil {
		return nil, errors.New("Linux account does not exist")
	}
	gidOut, err := exec.Command("id", "-g", systemUser).Output()
	if err != nil {
		return nil, errors.New("Linux account has no group")
	}
	if home != accountHome {
		// Create the directory as the account user so a planted symlink cannot redirect a root mkdir.
		if out, err := exec.Command("runuser", "-u", systemUser, "--", "mkdir", "-p", "--", home).CombinedOutput(); err != nil {
			return nil, fmt.Errorf("FTP directory: %s", strings.TrimSpace(string(out)))
		}
		real, err := filepath.EvalSymlinks(home)
		if err != nil || (real != accountHome && !strings.HasPrefix(real, accountHome+"/")) {
			return nil, errors.New("FTP home escapes the account home")
		}
	}
	if err := ensurePureFTP(map[string]string{}); err != nil {
		return nil, err
	}
	args := []string{"useradd", username, "-u", strings.TrimSpace(string(uidOut)), "-g", strings.TrimSpace(string(gidOut)), "-d", home, "-m"}
	cmd := exec.Command("pure-pw", args...)
	cmd.Stdin = strings.NewReader(password + "\n" + password + "\n")
	if out, err := cmd.CombinedOutput(); err != nil {
		if !strings.Contains(strings.ToLower(string(out)), "already exists") {
			return nil, fmt.Errorf("pure-pw useradd: %s", strings.TrimSpace(string(out)))
		}
		// An entry left from before may have another uid or folder: make it again, so the
		// login maps to this account's user and folder.
		_ = exec.Command("pure-pw", "userdel", username).Run()
		again := exec.Command("pure-pw", args...)
		again.Stdin = strings.NewReader(password + "\n" + password + "\n")
		if out, err := again.CombinedOutput(); err != nil {
			return nil, fmt.Errorf("pure-pw useradd: %s", strings.TrimSpace(string(out)))
		}
	}
	// Restore account: the login keeps the password it had (its hash from the backup's
	// panel.json); the random password above only made the entry.
	if hash := str(payload, "passwordHash"); hash != "" {
		if err := ftpSetHash(username, hash); err != nil {
			_ = exec.Command("pure-pw", "userdel", username).Run()
			return nil, err
		}
	}
	if err := purePWDB(); err != nil {
		return nil, err
	}
	_ = exec.Command("systemctl", "disable", "--now", "vsftpd").Run()
	if err := exec.Command("systemctl", "enable", "--now", "pure-ftpd").Run(); err != nil {
		return nil, fmt.Errorf("start pure-ftpd: %w", err)
	}
	_ = exec.Command("systemctl", "restart", "pure-ftpd").Run()
	return map[string]any{"username": username, "home": home, "active": true, "backend": "pure-ftpd"}, nil
}

// ftpDelete removes a virtual FTP login.
func ftpDelete(payload map[string]any) (map[string]any, error) {
	username := str(payload, "username")
	if !usernameRE.MatchString(username) && !ftpVirtualRE.MatchString(username) {
		return nil, errors.New("invalid FTP account")
	}
	if out, err := exec.Command("pure-pw", "userdel", username, "-m").CombinedOutput(); err != nil {
		return nil, fmt.Errorf("pure-pw userdel: %s", strings.TrimSpace(string(out)))
	}
	if err := purePWDB(); err != nil {
		return nil, err
	}
	_ = exec.Command("systemctl", "restart", "pure-ftpd").Run()
	return map[string]any{"username": username, "removed": true}, nil
}

// ftpSettings applies the server-wide FTP limits and restarts Pure-FTPd.
func ftpSettings(payload map[string]any) (map[string]any, error) {
	settings := map[string]string{
		"maxClients": str(payload, "maxClients"), "maxPerIP": str(payload, "maxPerIP"),
		"passiveMin": str(payload, "passiveMin"), "passiveMax": str(payload, "passiveMax"),
		"banner": str(payload, "banner"),
	}
	if err := ensurePureFTP(settings); err != nil {
		return nil, err
	}
	if err := exec.Command("systemctl", "restart", "pure-ftpd").Run(); err != nil {
		return nil, fmt.Errorf("pure-ftpd restart: %w", err)
	}
	return map[string]any{"settings": settings}, nil
}
