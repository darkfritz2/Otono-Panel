package main

// PHP runtimes: resolving an installed runtime, testing and restarting it, removing FPM
// pools, and the server-wide php.ini settings and extension switches.

import (
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"otonopanel/v3/internal/phprt"
)

// phpINIKeyRE is a php.ini directive or extension module name.
var phpINIKeyRE = regexp.MustCompile(`^[A-Za-z0-9_.]{1,64}$`)

// phpRuntimeInstalled resolves a runtime and checks that its binary exists.
func phpRuntimeInstalled(version, handler string) (phprt.Runtime, error) {
	rt, err := phprt.Get(version, handler)
	if err != nil {
		return rt, err
	}
	if !fileExists(rt.Binary) {
		if rt.Handler == phprt.LSPHP {
			return rt, fmt.Errorf("lsphp %s is not installed", version)
		}
		return rt, fmt.Errorf("PHP-FPM %s is not installed", version)
	}
	return rt, nil
}

// phpTest checks a runtime's configuration: php-fpm -t, or for lsphp that its CLI starts.
func phpTest(rt phprt.Runtime) error {
	if rt.Handler == phprt.LSPHP {
		// php -v exits 0 even with a broken ini; its startup warnings give it away.
		out, err := runFor(30*time.Second, rt.CLI, "-v")
		if err != nil || strings.Contains(out, "PHP Warning") || strings.Contains(out, "PHP Parse error") || strings.Contains(out, "syntax error") {
			return fmt.Errorf("lsphp %s: %s", rt.Version, lastLines(out, 3))
		}
		return nil
	}
	if out, err := runFor(30*time.Second, rt.Binary, "-t"); err != nil {
		return fmt.Errorf("php-fpm %s config test: %s", rt.Version, lastLines(out, 3))
	}
	return nil
}

// phpRestart applies runtime-wide changes (php.d): restarts the FPM unit, or gracefully
// restarts OpenLiteSpeed so new lsphp processes read them.
func phpRestart(rt phprt.Runtime) error {
	if rt.Handler == phprt.LSPHP && lswsInstalled() {
		// LiteSpeed Enterprise: a graceful restart starts new lsphp processes.
		if !serviceActive(olsUnit) {
			return nil
		}
		if out, err := runFor(2*time.Minute, "systemctl", "reload", olsUnit); err != nil {
			return fmt.Errorf("reload LiteSpeed: %s", lastLines(out, 2))
		}
		return nil
	}
	if rt.Handler == phprt.LSPHP {
		olsMu.Lock()
		defer olsMu.Unlock()
		if !olsRunning() {
			return nil
		} // nothing runs lsphp yet
		if out, err := olsReload(); err != nil {
			return fmt.Errorf("openlitespeed restart: %s", lastLines(out, 3))
		}
		return lsphpRestart()
	}
	if out, err := runFor(60*time.Second, "systemctl", "restart", rt.Service); err != nil {
		return fmt.Errorf("%s restart: %s", rt.Service, lastLines(out, 3))
	}
	// The account masters of this version read php.d again too (fpm_account.go).
	return restartAccountFPMs(rt)
}

// fpmReload makes sure an FPM unit runs and picks up pool changes.
func fpmReload(service string) error {
	if out, err := runFor(60*time.Second, "systemctl", "enable", "--now", service); err != nil {
		return fmt.Errorf("%s start: %s", service, lastLines(out, 3))
	}
	if out, err := runFor(60*time.Second, "systemctl", "reload", service); err != nil {
		return fmt.Errorf("%s reload: %s", service, lastLines(out, 3))
	}
	return nil
}

// removeSitePools deletes a site's FPM pool from every runtime except keep, reloading
// each master whose pools changed: the account's own masters (fpm_account.go) and the
// shared ones older setups used.
func removeSitePools(poolKey, keep string) {
	if user := poolUser(poolKey); usernameRE.MatchString(user) {
		unlock := fpmUserLock(user)
		for _, v := range fpmVersions {
			rt, err := phprt.Get(v, phprt.FPM)
			if err != nil {
				continue
			}
			path := accountPoolPath(user, poolKey, rt)
			if path != keep && fileExists(path) {
				_ = os.Remove(path)
				if err := accountFPMApply(user, rt); err != nil {
					log.Printf("php-fpm: %v", err)
				}
			}
			// The site's own master (per-site extensions) holds only this pool.
			if own := siteFPM(poolKey, rt); own.poolPath(poolKey) != keep && fileExists(filepath.Join(own.dir(), "php-fpm.conf")) {
				own.drop()
			}
		}
		unlock()
	}
	for _, dir := range phprt.PoolDirs() {
		path := filepath.Join(dir, "otono-"+poolKey+".conf")
		if path == keep || !fileExists(path) {
			continue
		}
		_ = os.Remove(path)
		if service := phprt.ServiceForPoolDir(dir); service != "" {
			_, _ = runFor(60*time.Second, "systemctl", "reload", service)
		}
	}
}

// removeAccountPools deletes every pool of an account from every runtime and stops the
// account's own masters.
func removeAccountPools(username string) {
	if usernameRE.MatchString(username) {
		unlock := fpmUserLock(username)
		for _, m := range accountFPMMasters() { // the sites' own masters too
			if m.user == username {
				m.drop()
			}
		}
		for _, v := range fpmVersions {
			if rt, err := phprt.Get(v, phprt.FPM); err == nil {
				accountFPMDrop(username, rt)
			}
		}
		unlock()
	}
	for _, dir := range phprt.PoolDirs() {
		pools, _ := filepath.Glob(filepath.Join(dir, "otono-"+username+"-*.conf"))
		if account := filepath.Join(dir, "otono-"+username+".conf"); fileExists(account) {
			pools = append(pools, account)
		} // provisioning pool
		for _, pool := range pools {
			_ = os.Remove(pool)
		}
		if len(pools) > 0 {
			if service := phprt.ServiceForPoolDir(dir); service != "" {
				_, _ = runFor(60*time.Second, "systemctl", "reload", service)
			}
		}
	}
}

// phpConfigure writes the admin's php.ini values for one runtime into its own ini file,
// then tests and restarts the runtime. A failed test or restart puts the old file back.
func phpConfigure(payload map[string]any) (map[string]any, error) {
	version := str(payload, "version")
	if version == "" {
		version = phprt.SystemVersion
	}
	rt, err := phpRuntimeInstalled(version, str(payload, "handler"))
	if err != nil {
		return nil, err
	}
	ini, _ := payload["ini"].(map[string]any)
	path := rt.INIPath()
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return nil, err
	}
	var builder strings.Builder
	builder.WriteString("; Otono Panel v3 PHP settings\n")
	keys := make([]string, 0, len(ini))
	for key := range ini {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if !phpINIKeyRE.MatchString(key) {
			return nil, fmt.Errorf("invalid php.ini key %q", key)
		}
		value := fmt.Sprint(ini[key])
		value = strings.ReplaceAll(strings.ReplaceAll(value, "\n", " "), "\r", " ")
		builder.WriteString(key + " = " + value + "\n")
	}
	temp, err := os.CreateTemp(filepath.Dir(path), ".otono-php-*.tmp")
	if err != nil {
		return nil, err
	}
	name := temp.Name()
	defer os.Remove(name)
	if _, err := temp.WriteString(builder.String()); err != nil {
		temp.Close()
		return nil, err
	}
	if err := temp.Chmod(0644); err != nil {
		temp.Close()
		return nil, err
	}
	if err := temp.Close(); err != nil {
		return nil, err
	}
	// Keep the old content for revert, then swap the new file in with a rename.
	original, readErr := os.ReadFile(path)
	if err := renameSynced(name, path); err != nil {
		return nil, err
	}
	revert := func() {
		if readErr == nil {
			_ = os.WriteFile(path, original, 0644)
		} else {
			_ = os.Remove(path)
		}
	}
	if err := phpTest(rt); err != nil {
		revert()
		return nil, err
	}
	if err := phpRestart(rt); err != nil {
		revert()
		_ = phpRestart(rt)
		return nil, err
	}
	return map[string]any{"version": version, "handler": rt.Handler, "iniPath": path, "applied": true}, nil
}

// phpExtensionList names the modules a runtime loads, and those that can be switched.
func phpExtensionList(rt phprt.Runtime) (map[string]any, error) {
	installed := []string{}
	out, err := runFor(30*time.Second, rt.CLI, "-m")
	if err != nil {
		return nil, fmt.Errorf("php -m: %s", lastLines(out, 3))
	}
	for _, line := range strings.Split(out, "\n") {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "[") {
			installed = append(installed, line)
		}
	}
	entries, err := os.ReadDir(rt.INIDir)
	if err != nil {
		return nil, err
	}
	modules := []map[string]any{}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".ini") && !strings.HasSuffix(name, ".ini.disabled") {
			continue
		}
		if extension := phpINIExtension(filepath.Join(rt.INIDir, name)); extension != "" {
			modules = append(modules, map[string]any{"name": extension, "enabled": strings.HasSuffix(name, ".ini"), "file": name})
		}
	}
	sort.Slice(modules, func(i, j int) bool { return str(modules[i], "name") < str(modules[j], "name") })
	return map[string]any{"installed": installed, "modules": modules}, nil
}

// phpExtension turns an installed extension on or off server-wide by renaming its ini
// file to or from *.ini.disabled.
func phpExtension(payload map[string]any) (map[string]any, error) {
	version := str(payload, "version")
	if version == "" {
		version = phprt.SystemVersion
	}
	if str(payload, "action") == "list" {
		rt, err := phpRuntimeInstalled(version, str(payload, "handler"))
		if err != nil {
			return nil, err
		}
		return phpExtensionList(rt)
	}
	extension := strings.TrimSpace(str(payload, "extension"))
	enable, _ := payload["enable"].(bool)
	if !phpINIKeyRE.MatchString(extension) {
		return nil, errors.New("invalid extension")
	}
	rt, err := phpRuntimeInstalled(version, str(payload, "handler"))
	if err != nil {
		return nil, err
	}
	dir := rt.INIDir
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	found := ""
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if !strings.HasSuffix(name, ".ini") && !strings.HasSuffix(name, ".ini.disabled") {
			continue
		}
		if phpINIExtension(filepath.Join(dir, name)) == extension {
			found = name
			break
		}
	}
	if found == "" {
		return nil, fmt.Errorf("extension %s is not installed", extension)
	}
	base := strings.TrimSuffix(strings.TrimSuffix(found, ".disabled"), ".ini")
	target := filepath.Join(dir, base+".ini")
	disabled := filepath.Join(dir, base+".ini.disabled")
	from, to := target, disabled
	if enable {
		from, to = disabled, target
	}
	if fileExists(from) {
		if err := os.Rename(from, to); err != nil {
			return nil, err
		}
		if err := phpTest(rt); err != nil {
			_ = os.Rename(to, from)
			return nil, err
		}
		if err := phpRestart(rt); err != nil {
			_ = os.Rename(to, from)
			_ = phpRestart(rt)
			return nil, err
		}
	} else if err := phpRestart(rt); err != nil {
		return nil, err
	}
	return map[string]any{"extension": extension, "enabled": enable}, nil
}

// phpINIExtension returns the extension= or zend_extension= module an ini file loads.
func phpINIExtension(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return phprt.INIExtension(string(raw))
}
