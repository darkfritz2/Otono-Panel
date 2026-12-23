// Pure-FTPd logins and settings.

package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

const (
	ftpConfigPath   = "/etc/pure-ftpd/pure-ftpd.conf"
	ftpConfigHeader = "# Otono Panel v3 Pure-FTPd configuration"
	// Pure-FTPd greets every client with a random entry of this file; it holds one.
	ftpBannerPath    = "/etc/pure-ftpd/otono-banner"
	ftpBannerDefault = "Otono FTP"
	ftpCertPath      = "/etc/pure-ftpd/otono-tls.pem"
)

// ftpNumberRE: the limits go into the config file as they are.
var ftpNumberRE = regexp.MustCompile(`^[0-9]{0,5}$`)

// ftpBannerRE: one printable line. A line with only "%" separates the entries of the file.
var ftpBannerRE = regexp.MustCompile(`^[^\x00-\x1f\x7f]{1,255}$`)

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
	return fmt.Sprintf(ftpConfigHeader+`
PureDB /etc/pure-ftpd/pureftpd.pdb
ChrootEveryone yes
NoAnonymous yes
Daemonize yes
MaxClientsNumber %s
MaxClientsPerIP %s
PassivePortRange %s %s
FortunesFile `+ftpBannerPath+`
CertFile `+ftpCertPath+`
TLS %s
`, maxClients, maxPerIP, passiveMin, passiveMax, ftpTLSMode(settings["tls"]))
}

// ftpTLSMode is Pure-FTPd's TLS level: 1 encrypts when the client asks for it, 2 refuses a
// sign-in without it.
func ftpTLSMode(value string) string {
	if value == "optional" {
		return "1"
	}
	return "2"
}

// ensureFTPCert writes the certificate and key Pure-FTPd uses: the hostname's, else a
// self-signed one. It reports whether the file changed.
func ensureFTPCert() (bool, error) {
	host, _ := os.Hostname()
	crt, key, err := catchAllCert("/etc/otono/ssl", host)
	if err != nil {
		return false, err
	}
	bundle := append(append([]byte{}, mustRead(key)...), mustRead(crt)...)
	if bytes.Equal(bundle, mustRead(ftpCertPath)) {
		return false, nil
	}
	return true, writeFileAtomic(ftpCertPath, bundle, 0600)
}

// ftpTLSSync keeps Pure-FTPd's certificate current (hourly, from main). A config of an older
// version, which had no TLS, gets it: required, or the client's choice when logins exist that
// a program without TLS may use (like migration 086).
func ftpTLSSync() error {
	raw, err := os.ReadFile(ftpConfigPath)
	if err != nil || !strings.HasPrefix(string(raw), ftpConfigHeader) {
		return nil // no FTP here, or not our config
	}
	changed, err := ensureFTPCert()
	if err != nil {
		return err
	}
	if !strings.Contains(string(raw), "\nTLS ") {
		mode := "2"
		if len(mustRead("/etc/pure-ftpd/pureftpd.passwd")) > 0 {
			mode = "1"
		}
		text := strings.TrimRight(string(raw), "\n") + "\nCertFile " + ftpCertPath + "\nTLS " + mode + "\n"
		if err := writeFileSynced(ftpConfigPath, []byte(text), 0644); err != nil {
			return err
		}
		changed = true
	}
	if changed {
		if out, err := exec.Command("systemctl", "try-restart", "pure-ftpd").CombinedOutput(); err != nil {
			return fmt.Errorf("restart pure-ftpd: %s", strings.TrimSpace(string(out)))
		}
	}
	return nil
}

// ensurePureFTP writes the Pure-FTPd config and banner and makes sure the password file exists
// (0600). Settings nil keeps a config the panel wrote before, else writes the defaults.
func ensurePureFTP(settings map[string]string) error {
	if err := os.MkdirAll("/etc/pure-ftpd", 0755); err != nil {
		return err
	}
	if settings == nil {
		// Only a login is added: the saved limits and banner stay.
		if raw, err := os.ReadFile(ftpConfigPath); err == nil && strings.HasPrefix(string(raw), ftpConfigHeader) {
			return touchFTPPasswords()
		}
		settings = map[string]string{}
	}
	for _, key := range []string{"maxClients", "maxPerIP", "passiveMin", "passiveMax"} {
		if !ftpNumberRE.MatchString(settings[key]) {
			return fmt.Errorf("invalid FTP setting %s", key)
		}
	}
	banner := strings.TrimSpace(settings["banner"])
	if banner == "" {
		banner = ftpBannerDefault
	}
	if !ftpBannerRE.MatchString(banner) || banner == "%" {
		return errors.New("invalid FTP banner")
	}
	if _, err := ensureFTPCert(); err != nil {
		return fmt.Errorf("FTP certificate: %w", err)
	}
	// The banner first: Pure-FTPd does not start with a config that names a missing file.
	if err := os.WriteFile(ftpBannerPath, []byte(banner+"\n"), 0644); err != nil {
		return err
	}
	// The agent's umask takes the read right away; Pure-FTPd reads the file without being root.
	if err := os.Chmod(ftpBannerPath, 0644); err != nil {
		return err
	}
	if err := writeFileSynced(ftpConfigPath, []byte(pureFTPConfig(settings)), 0644); err != nil {
		return err
	}
	return touchFTPPasswords()
}

// touchFTPPasswords makes the password file if it is missing, readable by root only.
func touchFTPPasswords() error {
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
	// The files' owner and the home belong together: else the login gets another account's
	// uid (or root's) in this home.
	if err := panelUserHome(systemUser, accountHome); err != nil {
		return nil, err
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
	if err := ensurePureFTP(nil); err != nil {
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
		"banner": str(payload, "banner"), "tls": str(payload, "tls"),
	}
	previous, readErr := os.ReadFile(ftpConfigPath)
	if err := ensurePureFTP(settings); err != nil {
		return nil, err
	}
	if err := exec.Command("systemctl", "restart", "pure-ftpd").Run(); err != nil {
		if readErr == nil { // refused settings must not leave the server without FTP
			_ = writeFileSynced(ftpConfigPath, previous, 0644)
			_ = exec.Command("systemctl", "restart", "pure-ftpd").Run()
		}
		return nil, fmt.Errorf("pure-ftpd restart: %w", err)
	}
	return map[string]any{"settings": settings}, nil
}
