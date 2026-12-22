package main

// Account PHP selector: per-site PHP options and extensions.
//
// Options that .user.ini cannot set, or must not set freely, go into the site's own PHP-FPM pool, or
// its virtual host where LiteSpeed runs lsphp:
//
//	allow_url_fopen, file_uploads   On / Off (PHP_INI_SYSTEM, so php_admin_value)
//	include_path                    ".", folders in the home, /usr/share/pear, /usr/share/php
//	open_basedir                    extra folders in the home; the document root and ~/tmp always stay
//	session.save_path               a folder in the home (default ~/tmp)
//	mail.force_extra_parameters     only "-f <address at one of the account's domains>"
//
// Extensions: every extension installed for the site's PHP version, on or off as the server has
// it, can be turned on or off per site. The choices are kept as differences from the server
// ("on" and "off" lists), so an extension the admin installs later reaches the site too. A site
// with choices runs in its own PHP-FPM master (fpm_account.go) or its own lsphp process
// (OpenLiteSpeed), started with its own php.d: links to the runtime's ini files, the
// site's choices applied (PHP_INI_SCAN_DIR). Dependencies and conflicts are checked by
// letting the PHP CLI start with that php.d.
//
// Everything here is checked twice: by the "check" action when the user saves, and again by
// site.apply when the pool is written (a stored value may have gone stale since).

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"otonopanel/v3/internal/phprt"
)

var (
	// Paths go into the pool file verbatim: no spaces, quotes, ';', '[' or newlines.
	phpSitePathRE = regexp.MustCompile(`^[A-Za-z0-9._/-]{1,200}$`)
	// Exactly one sendmail argument: "-f user@domain". Anything more (-X logfile, -C config) is refused.
	phpSiteMailRE = regexp.MustCompile(`^-f ([A-Za-z0-9._%+-]{1,64})@([A-Za-z0-9.-]{1,253})$`)
)

// System PEAR/PHP library folders a site may add to include_path.
var phpSiteSystemDirs = map[string]bool{"/usr/share/pear": true, "/usr/share/php": true}

// phpSiteOpts is the validated pool part of a site's PHP settings.
type phpSiteOpts struct {
	Basedir     string   // full open_basedir value
	SessionPath string   // full session.save_path value
	Lines       []string // further pool lines as "kind key value", kind = php_admin_value or php_value
	Dirs        []string // home folders named by the options; site.apply creates and labels them
	ErrorLog    string   // <document root>/error_log (docs/PHP.md); "" leaves PHP's default
	sysDirs     []string // system folders from include_path; added to open_basedir
}

// phpSitePath accepts a folder below home ("." too when dot is true) and returns it cleaned.
func phpSitePath(v, home string, dot bool) (string, error) {
	v = strings.TrimSpace(v)
	if dot && v == "." {
		return v, nil
	}
	if !phpSitePathRE.MatchString(v) || strings.Contains(v, "..") || !strings.HasPrefix(v, "/") {
		return "", fmt.Errorf("invalid path %q", v)
	}
	v = filepath.Clean(v)
	if !strings.HasPrefix(v, home+"/") {
		return "", fmt.Errorf("%s must be a folder inside your home directory", v)
	}
	// site.apply relabels these folders for PHP (SELinux). Never the mail store, ~/etc (mail
	// passwords) or hidden folders such as ~/.ssh: other services need their own labels.
	parts := strings.Split(strings.TrimPrefix(v, home+"/"), "/")
	if parts[0] == "mail" || parts[0] == "etc" {
		return "", fmt.Errorf("%s: ~/mail and ~/etc cannot be used", v)
	}
	for _, p := range parts {
		if strings.HasPrefix(p, ".") {
			return "", fmt.Errorf("%s: hidden folders cannot be used", v)
		}
	}
	return v, nil
}

// phpSiteOptions validates settings (the stored phpSettings) for a site whose pool otherwise uses
// "root:tmp" as open_basedir and tmp for sessions. domains are the account's own domains.
func phpSiteOptions(settings map[string]any, home, root, tmp string, domains []string) (phpSiteOpts, error) {
	o := phpSiteOpts{Basedir: root + ":" + tmp, SessionPath: tmp}
	keys := make([]string, 0, len(settings))
	for k := range settings {
		keys = append(keys, k)
	}
	sort.Strings(keys) // stable pool file, so an unchanged site does not reload PHP-FPM

	for _, k := range keys {
		v := strings.TrimSpace(fmt.Sprint(settings[k]))
		if v == "" {
			continue
		}
		switch k {
		case "allow_url_fopen", "file_uploads":
			if v != "On" && v != "Off" {
				return o, fmt.Errorf("%s: On or Off", k)
			}
			o.Lines = append(o.Lines, "php_admin_value "+k+" "+v)

		case "include_path":
			parts := []string{}
			for _, p := range strings.Split(v, ":") {
				if phpSiteSystemDirs[p] {
					parts = append(parts, p)
					o.sysDirs = append(o.sysDirs, p) // must also be readable under open_basedir
					continue
				}
				clean, err := phpSitePath(p, home, true)
				if err != nil {
					return o, fmt.Errorf("include_path: %v", err)
				}
				parts = append(parts, clean)
				if clean != "." {
					o.Dirs = append(o.Dirs, clean)
				}
			}
			if len(parts) > 10 {
				return o, errors.New("include_path: at most 10 entries")
			}
			// php_value: the site's own code may still change it with ini_set.
			o.Lines = append(o.Lines, "php_value include_path "+strings.Join(parts, ":"))

		case "open_basedir":
			extra := []string{}
			for _, p := range strings.Split(v, ":") {
				clean, err := phpSitePath(p, home, false)
				if err != nil {
					return o, fmt.Errorf("open_basedir: %v", err)
				}
				extra = append(extra, clean)
				o.Dirs = append(o.Dirs, clean)
			}
			if len(extra) > 10 {
				return o, errors.New("open_basedir: at most 10 entries")
			}
			o.Basedir += ":" + strings.Join(extra, ":")

		case "session.save_path":
			clean, err := phpSitePath(v, home, false)
			if err != nil {
				return o, fmt.Errorf("session.save_path: %v", err)
			}
			o.SessionPath = clean
			o.Dirs = append(o.Dirs, clean)

		case "mail.force_extra_parameters":
			m := phpSiteMailRE.FindStringSubmatch(v)
			ok := false
			for _, d := range domains {
				if m != nil && strings.EqualFold(m[2], d) {
					ok = true
				}
			}
			if !ok {
				return o, errors.New("mail.force_extra_parameters: only -f followed by an address at one of your domains")
			}
			o.Lines = append(o.Lines, "php_admin_value mail.force_extra_parameters \""+v+"\"")

		default:
			return o, fmt.Errorf("%s cannot be set here", k)
		}
	}
	if len(o.sysDirs) > 0 {
		o.Basedir += ":" + strings.Join(o.sysDirs, ":")
	}
	return o, nil
}

// vhostLines renders o.Lines as LiteSpeed's kind key "value" lines, each after indent.
func (o phpSiteOpts) vhostLines(indent string) string {
	var b strings.Builder
	for _, l := range o.Lines {
		kind, rest, _ := strings.Cut(l, " ")
		key, value, _ := strings.Cut(rest, " ")
		fmt.Fprintf(&b, "%s%s %s \"%s\"\n", indent, kind, key, strings.Trim(value, `"`))
	}
	return b.String()
}

// fpmLines renders o.Lines as PHP-FPM pool lines: kind[key] = value.
func (o phpSiteOpts) fpmLines() string {
	var b strings.Builder
	for _, l := range o.Lines {
		kind, rest, _ := strings.Cut(l, " ")
		key, value, _ := strings.Cut(rest, " ")
		fmt.Fprintf(&b, "%s[%s] = %s\n", kind, key, value)
	}
	return b.String()
}

// phpModule is one installed extension of a runtime: its name, its ini file in php.d (as
// installed: X.ini when on server-wide, X.ini.disabled when off) and whether it is on.
type phpModule struct {
	Name    string `json:"name"`
	File    string `json:"-"`
	Enabled bool   `json:"enabled"`
}

// phpModules lists the extensions (extension= or zend_extension= ini files) of a runtime.
func phpModules(rt phprt.Runtime) []phpModule {
	entries, _ := os.ReadDir(rt.INIDir)
	out := []phpModule{}
	for _, e := range entries {
		name := e.Name()
		enabled := strings.HasSuffix(name, ".ini")
		if e.IsDir() || (!enabled && !strings.HasSuffix(name, ".ini.disabled")) {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(rt.INIDir, name))
		if err != nil {
			continue
		}
		if ext := phprt.INIExtension(string(raw)); phpINIKeyRE.MatchString(ext) {
			out = append(out, phpModule{Name: ext, File: name, Enabled: enabled})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].File < out[j].File })
	return out
}

// phpChoices keeps only real differences from the server: an "on" extension that is off
// server-wide, an "off" one that is on. Unknown names go to skipped.
func phpChoices(rt phprt.Runtime, on, off []string) (keepOn, keepOff, skipped []string) {
	mods := map[string]phpModule{}
	for _, m := range phpModules(rt) {
		mods[m.Name] = m
	}
	seen := map[string]bool{} // a name in both lists counts once, as "on"
	for _, n := range on {
		m, ok := mods[n]
		switch {
		case seen[n]:
		case !ok:
			skipped = append(skipped, n)
		case !m.Enabled:
			keepOn = append(keepOn, n)
		}
		seen[n] = true
	}
	for _, n := range off {
		m, ok := mods[n]
		switch {
		case seen[n]:
		case !ok:
			skipped = append(skipped, n)
		case m.Enabled:
			keepOff = append(keepOff, n)
		}
		seen[n] = true
	}
	sort.Strings(keepOn)
	sort.Strings(keepOff)
	sort.Strings(skipped)
	return keepOn, keepOff, skipped
}

// phpScanLinks is the php.d of a site with these choices: link name -> ini file. Every
// other file of the runtime's php.d stays (settings, opcache's options).
func phpScanLinks(rt phprt.Runtime, on, off []string) map[string]string {
	turnOn, turnOff := map[string]bool{}, map[string]bool{}
	for _, n := range on {
		turnOn[n] = true
	}
	for _, n := range off {
		turnOff[n] = true
	}
	byFile := map[string]string{}
	for _, m := range phpModules(rt) {
		byFile[m.File] = m.Name
	}
	links := map[string]string{}
	entries, _ := os.ReadDir(rt.INIDir)
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() {
			continue
		}
		mod := byFile[name]
		switch {
		case strings.HasSuffix(name, ".ini"):
			if mod != "" && turnOff[mod] {
				continue
			}
			links[name] = filepath.Join(rt.INIDir, name)
		case strings.HasSuffix(name, ".ini.disabled") && mod != "" && turnOn[mod]:
			links[strings.TrimSuffix(name, ".disabled")] = filepath.Join(rt.INIDir, name)
		}
	}
	return links
}

// writeScanDir makes dir hold exactly the links of these choices; changed reports a
// difference. Links point at the runtime's files, so a package update reaches the site.
func writeScanDir(dir string, rt phprt.Runtime, on, off []string, mode os.FileMode) (changed bool, err error) {
	if err := os.MkdirAll(dir, mode); err != nil {
		return false, err
	}
	_ = os.Chmod(dir, mode)
	want := phpScanLinks(rt, on, off)
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		target, err := os.Readlink(filepath.Join(dir, e.Name()))
		if err == nil && want[e.Name()] == target {
			delete(want, e.Name())
			continue
		}
		_ = os.Remove(filepath.Join(dir, e.Name()))
		changed = true
	}
	for name, target := range want {
		if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
			return true, err
		}
		changed = true
	}
	return changed, nil
}

// readExtChoices reads extensions.json ({"on": [...], "off": [...]}); missing means none.
func readExtChoices(path string) (on, off []string) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil
	}
	var c struct{ On, Off []string }
	_ = json.Unmarshal(raw, &c)
	return c.On, c.Off
}

func writeExtChoices(path string, on, off []string) error {
	raw, _ := json.Marshal(map[string][]string{"on": on, "off": off})
	_, err := writeFileIfChanged(path, raw, 0640)
	return err
}

// PHP's own messages for a dependency or a conflict it can name.
var (
	phpRequiredRE    = regexp.MustCompile(`Cannot load module "?'?([A-Za-z0-9_]+)'?"? because required module "?'?([A-Za-z0-9_]+)'?"? is not loaded`)
	phpConflictingRE = regexp.MustCompile(`Cannot load module "?'?([A-Za-z0-9_]+)'?"? because conflicting module "?'?([A-Za-z0-9_]+)'?"? is already loaded`)
	// Most missing dependencies show only as this (with "undefined symbol").
	phpUnableRE = regexp.MustCompile(`Unable to load dynamic library '([A-Za-z0-9_./-]+?)(?:\.so)?'`)
)

// errPHPUnavailable: the PHP CLI itself did not run (missing binary, timeout), so nothing is
// known about the selection.
var errPHPUnavailable = errors.New("the PHP CLI did not run")

// phpCheckChoices starts the PHP CLI with the php.d these choices give and compares its
// output with a run on the server's own: a warning the server-wide ini already causes does
// not count against the site. A missing dependency or a conflict names both extensions.
func phpCheckChoices(rt phprt.Runtime, on, off []string) error {
	if len(on)+len(off) == 0 {
		return nil
	}
	base, err := runFor(30*time.Second, rt.CLI, "-r", "echo 'ok';")
	if err != nil || !strings.HasSuffix(strings.TrimSpace(base), "ok") {
		return errPHPUnavailable
	}
	dir, err := os.MkdirTemp("", "otono-phpcheck-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	if _, err := writeScanDir(filepath.Join(dir, "php.d"), rt, on, off, 0700); err != nil {
		return err
	}
	cmd := exec.Command(rt.CLI, "-r", "echo 'ok';")
	cmd.Env = append(os.Environ(), "PHP_INI_SCAN_DIR="+filepath.Join(dir, "php.d"))
	out, err := runCmdFor(cmd, 30*time.Second)
	if err == nil && strings.TrimSpace(out) == strings.TrimSpace(base) {
		return nil
	}
	if m := phpRequiredRE.FindStringSubmatch(out); m != nil {
		return fmt.Errorf("%s needs %s: turn %s on too (or %s off)", m[1], m[2], m[2], m[1])
	}
	if m := phpConflictingRE.FindStringSubmatch(out); m != nil {
		return fmt.Errorf("%s conflicts with %s: turn one of them off", m[1], m[2])
	}
	if m := phpUnableRE.FindStringSubmatch(out); m != nil {
		return fmt.Errorf("%s cannot be loaded with this selection (an extension it needs is off)", filepath.Base(m[1]))
	}
	return fmt.Errorf("PHP does not start with this selection: %s", lastLines(out, 2))
}

// stringList reads a JSON array of strings from a payload value; anything else is skipped.
func stringList(v any) []string {
	out := []string{}
	list, _ := v.([]any)
	for _, x := range list {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// phpSite is the "php.site" agent operation:
//
//	{action: "available", version, handler}
//	    lists every installed extension of that PHP runtime and whether it is on server-wide;
//	{action: "check", version, handler, homeDir, settings, on, off, domains}
//	    validates a selection before the panel stores it.
func phpSite(payload map[string]any) (map[string]any, error) {
	rt, err := phpRuntimeInstalled(str(payload, "version"), str(payload, "handler"))
	if err != nil {
		return nil, err
	}
	switch str(payload, "action") {
	case "available":
		return map[string]any{"modules": phpModules(rt)}, nil

	case "check":
		home, err := cleanManagedHome(str(payload, "homeDir"))
		if err != nil {
			return nil, err
		}
		settings, _ := payload["settings"].(map[string]any)
		// Root and tmp only shape the defaults here; the paths the user chose are what is checked.
		if _, err := phpSiteOptions(settings, home, filepath.Join(home, "public_html"), filepath.Join(home, "tmp"), stringList(payload["domains"])); err != nil {
			return nil, err
		}
		on, off, skipped := phpChoices(rt, stringList(payload["on"]), stringList(payload["off"]))
		if len(skipped) > 0 {
			return nil, fmt.Errorf("not installed for PHP %s: %s", rt.Version, strings.Join(skipped, ", "))
		}
		// lsphp: OpenLiteSpeed starts one PHP process per site (its own extprocessor);
		// LiteSpeed Enterprise starts them per account and PHP handler.
		if rt.Handler != phprt.FPM && currentStack() != "openlitespeed" {
			if len(settings) > 0 {
				return nil, errors.New("allow_url_fopen, file_uploads, include_path, open_basedir, session.save_path and mail.force_extra_parameters per site need PHP-FPM or OpenLiteSpeed. With LiteSpeed Enterprise, set values in .user.ini")
			}
			if len(on)+len(off) == 0 {
				return map[string]any{"ok": true, "on": on, "off": off}, nil
			}
			return nil, errors.New("LiteSpeed Enterprise loads one set of extensions per PHP version: extensions per site need PHP-FPM or OpenLiteSpeed")
		}
		if err := phpCheckChoices(rt, on, off); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true, "on": on, "off": off}, nil
	}
	return nil, errors.New("unknown action")
}

// phpSitePool turns the stored selector choices of a site (payload phpSettings, phpExtOn,
// phpExtOff, phpDomains) into what its PHP process gets. Values were checked when saved; one
// that no longer passes (a domain removed, an extension uninstalled, another PHP version) is
// left out and logged, and the site keeps working with the rest. prevScan is the site's php.d
// as it runs now ("" for none): when the PHP CLI cannot run, the site keeps its choices only if
// they are the ones it already runs with.
//
// The PHP CLI not running at all is an error when the site has choices it does not already
// run with: the job fails visibly instead of dropping the user's choices without a word.
func phpSitePool(payload map[string]any, rt phprt.Runtime, username, domain, home, root, tmpDir, prevScan string) (opts phpSiteOpts, on, off []string, err error) {
	settings, _ := payload["phpSettings"].(map[string]any)
	domains := stringList(payload["phpDomains"])
	opts, err = phpSiteOptions(settings, home, root, tmpDir, domains)
	if err != nil {
		// Keep every option that still passes on its own; drop only the failing ones.
		kept := map[string]any{}
		for k, v := range settings {
			if _, err := phpSiteOptions(map[string]any{k: v}, home, root, tmpDir, domains); err != nil {
				log.Printf("site %s: PHP option left out: %v", domain, err)
				continue
			}
			kept[k] = v
		}
		opts, _ = phpSiteOptions(kept, home, root, tmpDir, domains)
	}
	phpSiteLabelDirs(opts.Dirs, username, domain, home, root, tmpDir)
	// One file in the document root, as cPanel's public_html/error_log. An absolute path:
	// PHP-FPM resolves a relative error_log against its own folder (/usr), not the script's.
	opts.ErrorLog = filepath.Join(root, "error_log")

	on, off, skipped := phpChoices(rt, stringList(payload["phpExtOn"]), stringList(payload["phpExtOff"]))
	if len(skipped) > 0 {
		log.Printf("site %s: PHP extensions no longer installed, left out: %v", domain, skipped)
	}
	err = phpCheckChoices(rt, on, off)
	switch {
	case err == nil:
		return opts, on, off, nil
	case errors.Is(err, errPHPUnavailable):
		if prevScan != "" && phpScanMatches(prevScan, rt, on, off) {
			return opts, on, off, nil
		}
		return opts, nil, nil, fmt.Errorf("site %s: the PHP %s CLI does not run, so its extension choices cannot be checked; try again", domain, rt.Version)
	}
	log.Printf("site %s: PHP extension choices not applied (server defaults used): %v", domain, err)
	return opts, nil, nil, nil
}

// phpScanMatches reports whether dir already holds the php.d of these choices.
func phpScanMatches(dir string, rt phprt.Runtime, on, off []string) bool {
	want := phpScanLinks(rt, on, off)
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != len(want) {
		return false
	}
	for _, e := range entries {
		if t, err := os.Readlink(filepath.Join(dir, e.Name())); err != nil || want[e.Name()] != t {
			return false
		}
	}
	return true
}

// phpSiteLabelDirs creates the folders the options name and labels them for PHP. Under SELinux
// PHP-FPM (httpd_t) reads and writes only web-labelled folders; public_html and ~/tmp already
// are. The folder is created as the account user; openDirNoFollow refuses a symlink anywhere on
// the path, so the root-run chcon cannot be steered outside the home.
func phpSiteLabelDirs(dirs []string, username, domain, home, root, tmpDir string) {
	for _, dir := range dirs {
		if dir == root || strings.HasPrefix(dir, root+"/") || dir == tmpDir || strings.HasPrefix(dir, tmpDir+"/") {
			continue
		}
		if out, err := userRun(username, home, 30*time.Second, "", nil, "/usr/bin/mkdir", "-p", "-m", "0750", "--", dir); err != nil {
			log.Printf("site %s: PHP folder %s: %s", domain, dir, lastLines(out, 1))
			continue
		}
		fd, err := openDirNoFollow(home, dir)
		if err != nil {
			log.Printf("site %s: PHP folder %s: %v", domain, dir, err)
			continue
		}
		label := exec.Command("chcon", "-R", "-t", "httpd_sys_rw_content_t", "/dev/fd/3/.")
		label.ExtraFiles = []*os.File{fd}
		_ = label.Run()
		fd.Close()
	}
}
