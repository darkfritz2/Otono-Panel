// Package phprt maps a PHP version and handler to where that runtime lives on disk.
//
// Two stacks exist side by side:
//   - "fpm": PHP-FPM for Apache and NGINX sites. 8.3 is the system (AppStream) PHP;
//     every other version is a Remi software collection (phpXY-php-fpm).
//   - "lsphp": LiteSpeed's lsphpXY, run by OpenLiteSpeed through LSAPI. Where LiteSpeed
//     builds none (NoLSPHP), OpenLiteSpeed sites run on PHP-FPM too.
package phprt

import (
	"fmt"
	"os"
	"path"
	"regexp"
	"strings"
	"sync"
)

const (
	FPM   = "fpm"
	LSPHP = "lsphp"
	// SystemVersion is the PHP the OS ships; it is never installed or removed by the panel.
	SystemVersion = "8.3"
	LSWSRoot      = "/usr/local/lsws"
)

var (
	versionRE  = regexp.MustCompile(`^(7\.4|8\.[0-6])$`)
	releaseRE  = regexp.MustCompile(`(?m)^VERSION_ID="?([0-9.]+)`)
	remiPkgRE  = regexp.MustCompile(`^php([78][0-9])-php-`)
	lsphpPkgRE = regexp.MustCompile(`^lsphp([78][0-9])-`)
	remiDirRE  = regexp.MustCompile(`^/etc/opt/remi/php([0-9]{2})/php-fpm\.d$`)
)

// Runtime describes one installed (or installable) PHP runtime.
type Runtime struct {
	Version   string `json:"version"`
	Handler   string `json:"handler"`
	System    bool   `json:"system"`
	Binary    string `json:"binary"`    // php-fpm or lsphp
	Service   string `json:"service"`   // systemd unit to reload after changes
	PoolDir   string `json:"poolDir"`   // FPM pool directory; empty for lsphp
	LogDir    string `json:"logDir"`    // FPM log directory (httpd_log_t); empty for lsphp
	INIDir    string `json:"iniDir"`    // scanned php.d directory
	CLI       string `json:"cli"`       // php CLI of the same build
	PkgPrefix string `json:"pkgPrefix"` // RPM name prefix of its extensions
}

// ValidVersion reports whether a version string is one the panel can manage.
func ValidVersion(version string) bool { return versionRE.MatchString(version) }

// Digits turns "8.4" into "84".
func Digits(version string) string { return strings.ReplaceAll(version, ".", "") }

// elRelease is VERSION_ID of the OS ("10.1"); a variable for the tests.
// shortcut: of this server, also for a site on another node; ask the node's agent once nodes run
// different OS releases.
var elRelease = sync.OnceValue(func() string {
	raw, _ := os.ReadFile("/etc/os-release")
	if m := releaseRE.FindStringSubmatch(string(raw)); m != nil {
		return m[1]
	}
	return ""
})

// NoLSPHP reports whether LiteSpeed builds no lsphp of a version for this OS: 7.4 and 8.0 on EL10.
func NoLSPHP(version string) bool {
	return strings.HasPrefix(elRelease(), "10") && (version == "7.4" || version == "8.0")
}

// HandlerFor returns the PHP handler a web engine runs a version with.
func HandlerFor(engine, version string) string {
	switch engine {
	case "openlitespeed", "litespeed":
		if NoLSPHP(version) {
			return FPM // OpenLiteSpeed passes PHP to the site's PHP-FPM pool instead
		}
		return LSPHP
	case "lsws":
		return LSPHP // LiteSpeed Enterprise ignores PHP-FPM handlers
	}
	return FPM
}

// Get resolves a version and handler ("" means fpm).
func Get(version, handler string) (Runtime, error) {
	if handler == "" {
		handler = FPM
	}
	if !ValidVersion(version) {
		return Runtime{}, fmt.Errorf("unsupported PHP version %q", version)
	}
	d := Digits(version)
	switch handler {
	case FPM:
		if version == SystemVersion {
			return Runtime{Version: version, Handler: FPM, System: true, Binary: "/usr/sbin/php-fpm", Service: "php-fpm",
				PoolDir: "/etc/php-fpm.d", LogDir: "/var/log/php-fpm", INIDir: "/etc/php.d", CLI: "/usr/bin/php", PkgPrefix: "php-"}, nil
		}
		return Runtime{Version: version, Handler: FPM, Binary: "/opt/remi/php" + d + "/root/usr/sbin/php-fpm", Service: "php" + d + "-php-fpm",
			PoolDir: "/etc/opt/remi/php" + d + "/php-fpm.d", LogDir: "/var/opt/remi/php" + d + "/log/php-fpm", INIDir: "/etc/opt/remi/php" + d + "/php.d",
			CLI: "/opt/remi/php" + d + "/root/usr/bin/php", PkgPrefix: "php" + d + "-php-"}, nil
	case LSPHP:
		base := LSWSRoot + "/lsphp" + d
		return Runtime{Version: version, Handler: LSPHP, Binary: base + "/bin/lsphp", Service: "lshttpd",
			INIDir: base + "/etc/php.d", CLI: base + "/bin/php", PkgPrefix: "lsphp" + d + "-"}, nil
	}
	return Runtime{}, fmt.Errorf("unknown PHP handler %q", handler)
}

// INIPath is the panel-managed ini file of a runtime.
func (r Runtime) INIPath() string { return r.INIDir + "/99-otono.ini" }

// Socket is the FPM socket of one site's pool on this runtime. The version is part of
// the name so the old and new pool can run side by side while a site switches.
func (r Runtime) Socket(poolKey string) string {
	return "/run/php-fpm/otono-" + poolKey + "-" + Digits(r.Version) + ".sock"
}

// FromPackage finds the runtime an RPM belongs to: php-* (system), phpXY-php-* (Remi)
// or lsphpXY-* (LiteSpeed). ok is false for anything else.
func FromPackage(name string) (Runtime, bool) {
	if strings.HasPrefix(name, "php-") {
		rt, _ := Get(SystemVersion, FPM)
		return rt, true
	}
	if m := remiPkgRE.FindStringSubmatch(name); m != nil {
		if rt, err := Get(m[1][:1]+"."+m[1][1:], FPM); err == nil && !rt.System {
			return rt, true
		}
	}
	if m := lsphpPkgRE.FindStringSubmatch(name); m != nil {
		if rt, err := Get(m[1][:1]+"."+m[1][1:], LSPHP); err == nil {
			return rt, true
		}
	}
	return Runtime{}, false
}

// PoolDirs lists every FPM pool directory a site's pool may have been written to.
func PoolDirs() []string {
	dirs := []string{"/etc/php-fpm.d"}
	for _, v := range []string{"7.4", "8.0", "8.1", "8.2", "8.4", "8.5", "8.6"} {
		rt, _ := Get(v, FPM)
		dirs = append(dirs, rt.PoolDir)
	}
	return dirs
}

// ServiceForPoolDir returns the FPM unit that reads a pool directory.
func ServiceForPoolDir(dir string) string {
	if dir == "/etc/php-fpm.d" {
		return "php-fpm"
	}
	if m := remiDirRE.FindStringSubmatch(dir); m != nil {
		return "php" + m[1] + "-php-fpm"
	}
	return ""
}

var iniExtensionRE = regexp.MustCompile(`(?m)^[ \t]*(?:zend_)?extension[ \t]*=[ \t]*"?([^";\s]+)`)

// INIExtension is the extension a php.d file loads, "" for none. LiteSpeed's packages write
// spaces around the "=".
func INIExtension(text string) string {
	m := iniExtensionRE.FindStringSubmatch(text)
	if m == nil {
		return ""
	}
	return strings.TrimSuffix(path.Base(m[1]), ".so")
}
