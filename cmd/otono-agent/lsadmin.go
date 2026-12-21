package main

// LiteSpeed WebAdmin console: status and the "admin" password. The panel reaches the
// console through its gate (api/lsgate.go); the console itself listens on 127.0.0.1:7080
// (olsBootstrap binds it there).

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const lsadminEnableFile = olsRoot + "/admin/conf/enable_webadmin"

var lsadminLoopbackRE = regexp.MustCompile(`(?m)^\s*address\s+127\.0\.0\.1:7080\s*$`)

// lsadminOp: {action: "status"} or {action: "password", password}.
func lsadminOp(payload map[string]any) (map[string]any, error) {
	if lswsInstalled() {
		return lsadminLSWS(payload)
	}
	if !fileExists(olsAdmin) {
		return map[string]any{"installed": false, "running": false}, nil
	}
	if str(payload, "action") == "password" {
		if err := lsadminSetPassword(str(payload, "password")); err != nil {
			return nil, err
		}
	}
	if action := str(payload, "action"); action == "enable" || action == "disable" {
		if action == "enable" && !olsInUse() {
			return nil, errors.New("OpenLiteSpeed is turned off: switch the web server to it first")
		}
		if err := lsadminSetEnabled(action == "enable"); err != nil {
			return nil, err
		}
	}
	conf, _ := os.ReadFile(olsAdmin)
	return map[string]any{"installed": true, "running": olsRunning(), "enabled": fileExists(olsWebAdminFlag) && fileExists(lsadminEnableFile), "loopback": lsadminLoopbackRE.Match(conf), "user": "admin"}, nil
}

// lsadminSetPassword sets the console's "admin" password (bcrypt, as both LiteSpeed
// products read admin/conf/htpasswd).
func lsadminSetPassword(password string) error {
	if len(password) < 12 || len(password) > 72 || strings.ContainsAny(password, "\r\n\x00") {
		return errors.New("the password needs 12 to 72 characters")
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	path := filepath.Join(olsRoot, "admin/conf/htpasswd")
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	lines := []string{"admin:" + string(hash)}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "admin:") {
			continue
		}
		lines = append(lines, line)
	}
	if err := writeKeepingOwner(path, []byte(strings.Join(lines, "\n")+"\n")); err != nil {
		return err
	}
	return os.Chmod(path, 0600)
}

// lsadminLSWS: LiteSpeed Enterprise (6.3+) serves its console, like OpenLiteSpeed, only
// while admin/conf/enable_webadmin exists, to the clients listed there: the panel gate on
// 127.0.0.1. The install and every switch to the stack keep the listener on 127.0.0.1:7080
// (lswsLockConsole).
func lsadminLSWS(payload map[string]any) (map[string]any, error) {
	switch action := str(payload, "action"); action {
	case "password":
		if err := lsadminSetPassword(str(payload, "password")); err != nil {
			return nil, err
		}
	case "enable", "disable":
		if err := lswsLockConsole(); err != nil {
			return nil, err
		}
		if action == "enable" {
			if err := os.WriteFile(lsadminEnableFile, []byte("# Otono Panel: WebAdmin through the panel gate only\n127.0.0.1\n"), 0600); err != nil {
				return nil, err
			}
			_ = exec.Command("chown", "lsadm:lsadm", lsadminEnableFile).Run()
		} else if err := os.Remove(lsadminEnableFile); err != nil && !os.IsNotExist(err) {
			return nil, err
		}
		if serviceActive(olsUnit) { // read at start: a graceful restart applies it
			if out, err := runFor(2*time.Minute, "systemctl", "reload", olsUnit); err != nil {
				return nil, fmt.Errorf("LiteSpeed restart: %s", lastLines(out, 2))
			}
		}
	}
	conf, _ := os.ReadFile(lswsAdminXML)
	return map[string]any{"installed": true, "product": "lsws", "running": serviceActive(olsUnit), "enabled": fileExists(lsadminEnableFile),
		"loopback": strings.Contains(string(conf), "<address>127.0.0.1:7080</address>"), "user": "admin"}, nil
}

// lsadminSetEnabled turns the WebAdmin console on (on 127.0.0.1:7080 only) or off.
func lsadminSetEnabled(on bool) error {
	olsMu.Lock()
	defer olsMu.Unlock()
	if on {
		admin, err := os.ReadFile(olsAdmin)
		if err != nil {
			return err
		}
		patched := regexp.MustCompile(`(?m)^(\s*address\s+)\S*:7080\s*$`).ReplaceAll(admin, []byte("${1}127.0.0.1:7080"))
		if !lsadminLoopbackRE.Match(patched) {
			return errors.New("the WebAdmin listener could not be limited to 127.0.0.1:7080")
		}
		if err := writeKeepingOwner(olsAdmin, patched); err != nil {
			return err
		}
		if err := os.WriteFile(olsWebAdminFlag, []byte("on\n"), 0600); err != nil {
			return err
		}
		// OpenLiteSpeed 1.9+ serves the console only with this file, listing allowed clients:
		// the panel gate, which connects from 127.0.0.1.
		if err := os.WriteFile(lsadminEnableFile, []byte("# Otono Panel: WebAdmin through the panel gate only\n127.0.0.1\n"), 0600); err != nil {
			return err
		}
		_ = exec.Command("chown", "lsadm:lsadm", lsadminEnableFile).Run()
	} else {
		_ = os.Remove(olsWebAdminFlag)
		_ = os.Remove(lsadminEnableFile)
	}
	raw, err := os.ReadFile(olsConf)
	if err != nil {
		return err
	}
	re := regexp.MustCompile(`(?m)^disableWebAdmin\s+.*$`)
	line := fmt.Sprintf("%-32s %s", "disableWebAdmin", olsWebAdminValue())
	config := string(raw)
	if re.MatchString(config) {
		config = re.ReplaceAllLiteralString(config, line)
	} else {
		config = line + "\n" + config
	}
	if err := writeKeepingOwner(olsConf, []byte(config)); err != nil {
		return err
	}
	if olsRunning() { // the console is set up only at a full start
		if out, err := runFor(90*time.Second, "systemctl", "restart", olsUnit); err != nil {
			return fmt.Errorf("LiteSpeed restart: %s", lastLines(out, 2))
		}
	}
	return nil
}
