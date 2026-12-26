package main

// Site-compromise detections, part 3: files of the sites. detect.files walks each site
// root for PHP in upload folders, dangerous .htaccess handlers and WordPress installs;
// detect.wpverify compares one WordPress tree (core or one plugin) with the official
// checksums otonod fetched; detect.quarantine moves a file into the account's own
// quarantine folder, and back.
//
// The walk is fd-relative with O_NOFOLLOW from a root opened by openSafe, so a symlink or
// a folder swapped mid-walk cannot lead root outside the account home. No file is run.

import (
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

// walkEntry is one regular file met by walkNoFollow.
type walkEntry struct {
	rel  string // relative to the walk root, with /
	size int64
	// ctime is when the content, name, owner or mode last changed (Unix time). Unlike mtime an
	// account cannot set it.
	ctime int64
	dir   int // fd of its folder, valid during the callback
	name  string
}

// open opens the file for reading, refusing anything but a regular file.
func (e walkEntry) open() (*os.File, error) {
	fd, err := unix.Openat(e.dir, e.name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), e.rel)
	if info, err := file.Stat(); err != nil || !info.Mode().IsRegular() {
		file.Close()
		return nil, errors.New("not a regular file")
	}
	return file, nil
}

// walkMaxDepth is how many folders below the root a walk goes.
const walkMaxDepth = 40

// errWalkLimit stops a walk that met too many entries.
var errWalkLimit = errors.New("too many files")

// errWalkClosed: the names of a folder are there, the files are out of reach.
var errWalkClosed = errors.New("the folder cannot be entered")

// walkNoFollow calls fn for every regular file below root (an absolute path in an account
// home), at most maxEntries entries and 40 levels deep. Symlinks are skipped.
func walkNoFollow(root string, maxEntries int, fn func(walkEntry)) error {
	return walkPruned(root, maxEntries, nil, nil, fn)
}

// walkPruned is walkNoFollow that skips every folder for which skip(rel) is true. closed (may be
// nil) is told about folders whose files stay unseen although PHP of the account can run them
// now (mode 0311: no list, but a known name opens) or after a chmod by their owner.
func walkPruned(root string, maxEntries int, skip func(rel string) bool, closed func(rel string), fn func(walkEntry)) error {
	dir, err := openSafe(root, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	count := 0
	tell := func(parent int, name, rel string, owner uint32) {
		if closed != nil && (int(owner) == os.Geteuid() || unix.Faccessat(parent, name, unix.X_OK, unix.AT_EACCESS) == nil) {
			closed(rel)
		}
	}
	var walk func(fd int, rel string, depth int) error
	walk = func(fd int, rel string, depth int) error {
		names, err := readDirNames(fd)
		if err != nil {
			return err
		}
		for _, name := range names {
			if count++; count > maxEntries {
				return errWalkLimit
			}
			var st unix.Stat_t
			if err := unix.Fstatat(fd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err == unix.EACCES {
				return errWalkClosed // it may be listed, not entered: the same for every name
			} else if err != nil {
				continue
			}
			child := name
			if rel != "" {
				child = rel + "/" + name
			}
			switch st.Mode & unix.S_IFMT {
			case unix.S_IFREG:
				fn(walkEntry{rel: child, size: st.Size, ctime: int64(st.Ctim.Sec), dir: fd, name: name})
			case unix.S_IFDIR:
				// skip first: it sees a folder that is too deep as well, and can tell (malware_scan.go).
				if skip != nil && skip(child) || depth >= walkMaxDepth {
					continue
				}
				sub, err := unix.Openat(fd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
				if err != nil {
					if err != unix.ENOENT { // gone meanwhile
						tell(fd, name, child, st.Uid)
					}
					continue
				}
				err = walk(sub, child, depth+1)
				unix.Close(sub)
				if err == errWalkLimit {
					return err
				}
				if err != nil {
					tell(fd, name, child, st.Uid)
				}
			}
		}
		return nil
	}
	defer dir.Close()
	return walk(int(dir.Fd()), "", 0)
}

// readDirNames lists a folder by its fd without moving the caller's handle.
func readDirNames(fd int) ([]string, error) {
	dup, err := unix.Openat(fd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(dup), ".")
	defer file.Close()
	return file.Readdirnames(-1)
}

// headOf reads at most n bytes of a walked file.
func headOf(e walkEntry, n int64) []byte {
	file, err := e.open()
	if err != nil {
		return nil
	}
	defer file.Close()
	raw, _ := io.ReadAll(io.LimitReader(file, n))
	return raw
}

// Our own heuristics.
var (
	phpExtRE = regexp.MustCompile(`(?i)\.(php\d?|phtml|pht|phar)$`)
	// Upload folders of WordPress, Joomla, OpenCart, PrestaShop and generic sites.
	uploadDirRE = regexp.MustCompile(`(^|/)(wp-content/uploads|uploads?|images|image/cache|image/catalog|img|media|files)(/|$)`)
	// Code folders whose own subfolders may be called images or media: never "uploads".
	codeDirRE = regexp.MustCompile(`(^|/)(wp-content/plugins|wp-content/themes|wp-content/mu-plugins|wp-includes|wp-admin|vendor|node_modules|libraries|modules|plugins|themes|admin|catalog/controller|system)(/|$)`)
	// A placeholder index.php (WordPress "Silence is golden", PrestaShop's redirect) holds none of these.
	phpRiskyRE = regexp.MustCompile(`(?i)\$_(GET|POST|REQUEST|COOKIE|SERVER|FILES)|eval\s*\(|base64_decode|assert\s*\(|system\s*\(|exec\s*\(|passthru|shell_exec|popen|proc_open|create_function|gzinflate|str_rot13|include|require|file_put_contents|move_uploaded_file|\$GLOBALS|php://input|call_user_func|preg_replace\s*\(|\\x[0-9a-f]{2}`)
	// A handler or type that makes the web server run a file as PHP.
	htHandlerRE = regexp.MustCompile(`(?im)^\s*(AddHandler|SetHandler|AddType|ForceType)\s+[^\n]*(php|x-httpd|lsapi|proxy:fcgi|cgi-script)[^\n]*$`)
	// Directives that make PHP load another file with every request, or turn the engine on.
	htPrependRE = regexp.MustCompile(`(?im)^\s*php_(?:admin_)?(?:value|flag)\s+(auto_prepend_file|auto_append_file|engine)\b[^\n]*$`)
	// PHP off in a folder is protection, not an attack.
	htEngineOffRE = regexp.MustCompile(`(?i)\bengine\s+["']?(off|0)\b`)
	// A file that ends before it does anything: plugins keep data behind this line, so that nobody can read it.
	// Comment lines may come first (Sucuri's data files), without a "?": "?>" ends a comment line as well.
	// [ \t\r\n] and not \s: after a form feed PHP sees no open tag here, and runs a later one.
	phpEndsRE = regexp.MustCompile(`^<\?php[ \t\r\n]+(?://[^\r\n?]*\r?\n[ \t\r\n]*)*(?i:exit|die)[ \t\r\n]*(\([ \t\r\n]*\d{0,3}[ \t\r\n]*\))?[ \t\r\n]*;`)
	// Extensions that are never PHP: a handler naming one of these is a disguise.
	htFakeExtRE  = regexp.MustCompile(`(?i)\.(jpe?g|png|gif|ico|bmp|webp|svg|txt|css|js|html?|xml|json|zip|pdf)\b`)
	wpVersionRE  = regexp.MustCompile(`\$wp_version\s*=\s*'([0-9][0-9a-z.\-]{0,20})'`)
	wpLocaleRE   = regexp.MustCompile(`\$wp_local_package\s*=\s*'([a-zA-Z]{2,3}(?:_[A-Za-z0-9]{2,8}){0,2})'`)
	pluginNameRE = regexp.MustCompile(`(?im)^[ \t/*#@]*Plugin Name\s*:`)
	pluginVerRE  = regexp.MustCompile(`(?im)^[ \t/*#@]*Version\s*:\s*([0-9][0-9A-Za-z.\-]{0,30})`)
	slugRE       = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,99}$`)
)

// fileFinding is one finding of detect.files or detect.wpverify.
type fileFinding struct {
	Rule     string `json:"rule"`
	Severity string `json:"severity"`
	Title    string `json:"title"`
	Path     string `json:"path"` // absolute
	Detail   string `json:"detail"`
}

// wpInstall is a WordPress tree found in a site root.
type wpInstall struct {
	Root    string            `json:"root"` // absolute
	Version string            `json:"version"`
	Locale  string            `json:"locale"`
	Plugins map[string]string `json:"plugins"` // slug -> version
}

// inUploads is true for a folder (relative to the site root) that holds uploaded files: an
// upload folder name that is not itself inside a code folder (a plugin's own "images").
func inUploads(dir string) bool {
	loc := uploadDirRE.FindStringIndex(dir)
	return loc != nil && !codeDirRE.MatchString(dir[:loc[0]])
}

// harmlessUpload: a PHP file in an upload folder that does nothing: empty, one that ends at its first line, or a small
// placeholder index.php.
func harmlessUpload(name string, size int64, head []byte) bool {
	return size == 0 || endsAtStart(name, head) || strings.EqualFold(name, "index.php") && size < 4096 && !phpRiskyRE.Match(head)
}

// endsAtStart: PHP stops before the file does anything, whatever follows.
// A .phar (also x.phar.php) goes on after its first line: another file can run what is packed in it.
func endsAtStart(name string, head []byte) bool {
	return phpEndsRE.Match(head) && !strings.Contains(strings.ToLower(name), ".phar")
}

// checkHtaccess returns the dangerous lines of one .htaccess, or nothing.
func checkHtaccess(rel, text string) (severity, detail string) {
	uploads := inUploads(filepath.Dir(rel))
	for _, line := range htHandlerRE.FindAllString(text, -1) {
		line = strings.TrimSpace(line)
		if htFakeExtRE.MatchString(line) || uploads {
			return "critical", cleanText(line, 200)
		}
	}
	for _, m := range htPrependRE.FindAllStringSubmatch(text, -1) {
		if !strings.EqualFold(m[1], "engine") || uploads && !htEngineOffRE.MatchString(m[0]) {
			return "warning", cleanText(strings.TrimSpace(m[0]), 200)
		}
	}
	return "", ""
}

// detectFiles is the detect.files operation. Payload: username, homeDir, roots (absolute
// site roots inside the home).
func detectFiles(payload map[string]any) (map[string]any, error) {
	username := str(payload, "username")
	home, err := cleanManagedHome(str(payload, "homeDir"))
	if err != nil {
		return nil, err
	}
	if err := panelUserHome(username, home); err != nil {
		return nil, err
	}
	findings := []fileFinding{}
	installs := []wpInstall{}
	errs := []string{}
	seen := map[string]bool{}
	for _, root := range anyStrings(payload["roots"]) {
		root = filepath.Clean(root)
		if !strings.HasPrefix(root, home+"/") || strings.ContainsAny(root, "\n\x00") || seen[root] {
			continue
		}
		seen[root] = true
		closeSecretFiles(username, home, root)
		wpRoots := map[string]bool{}
		err := walkNoFollow(root, 300000, func(e walkEntry) {
			abs := root + "/" + e.rel
			base := strings.ToLower(e.name)
			switch {
			case base == ".htaccess" && e.size < 1<<20:
				if sev, line := checkHtaccess(e.rel, string(headOf(e, 1<<20))); sev != "" {
					findings = append(findings, fileFinding{"htaccess-handler", sev, "Dangerous .htaccess directive", abs, line})
				}
			case phpExtRE.MatchString(base) && inUploads(filepath.Dir(e.rel)):
				if harmlessUpload(base, e.size, headOf(e, 4096)) {
					return
				}
				findings = append(findings, fileFinding{"php-in-uploads", "critical", "PHP file in an upload folder", abs, fmt.Sprintf("%d bytes", e.size)})
			case e.rel == "wp-includes/version.php" || strings.HasSuffix(e.rel, "/wp-includes/version.php"):
				if strings.Count(e.rel, "/") <= 3 {
					wpRoots[strings.TrimSuffix(strings.TrimSuffix(e.rel, "wp-includes/version.php"), "/")] = true
				}
			}
			if len(findings) > 1000 {
				findings = findings[:1000]
			}
		})
		if err != nil {
			errs = append(errs, cleanText(root+": "+err.Error(), 300))
		}
		for rel := range wpRoots {
			wp := root
			if rel != "" {
				wp = root + "/" + rel
			}
			if install, ok := wordpressInventory(wp); ok {
				installs = append(installs, install)
			}
		}
	}
	return map[string]any{"findings": findings, "wordpress": installs, "errors": errs}, nil
}

// wordpressInventory reads the core version and the plugin versions of one install from
// the files' text (nothing is run).
func wordpressInventory(root string) (wpInstall, bool) {
	raw, err := readNoFollow(root + "/wp-includes/version.php")
	if err != nil || raw == nil {
		return wpInstall{}, false
	}
	m := wpVersionRE.FindSubmatch(raw)
	if m == nil {
		return wpInstall{}, false
	}
	install := wpInstall{Root: root, Version: string(m[1]), Locale: "en_US", Plugins: map[string]string{}}
	if l := wpLocaleRE.FindSubmatch(raw); l != nil {
		install.Locale = string(l[1])
	}
	dir, err := openSafe(root+"/wp-content/plugins", unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return install, true
	}
	defer dir.Close()
	names, _ := readDirNames(int(dir.Fd()))
	for _, slug := range names {
		if !slugRE.MatchString(slug) || len(install.Plugins) >= 200 {
			continue
		}
		sub, err := unix.Openat(int(dir.Fd()), slug, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			continue
		}
		files, _ := readDirNames(sub)
		// The main file is usually <slug>.php; else the first top-level PHP with a header.
		ordered := []string{slug + ".php"}
		for _, f := range files {
			if strings.HasSuffix(f, ".php") && f != slug+".php" && len(ordered) < 30 {
				ordered = append(ordered, f)
			}
		}
		for _, f := range ordered {
			var st unix.Stat_t
			if unix.Fstatat(sub, f, &st, unix.AT_SYMLINK_NOFOLLOW) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG {
				continue
			}
			head := headOf(walkEntry{rel: slug + "/" + f, dir: sub, name: f}, 8192)
			if pluginNameRE.Match(head) {
				if v := pluginVerRE.FindSubmatch(head); v != nil {
					install.Plugins[slug] = string(v[1])
				}
				break
			}
		}
		unix.Close(sub)
	}
	return install, true
}

// fileMD5 hashes a walked file (at most 64 MB).
func fileMD5(e walkEntry) string {
	file, err := e.open()
	if err != nil {
		return ""
	}
	defer file.Close()
	h := md5.New()
	if _, err := io.Copy(h, io.LimitReader(file, 64<<20)); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

var md5RE = regexp.MustCompile(`^[0-9a-f]{32}$`)

// detectWPVerify is the detect.wpverify operation. Payload: username, homeDir, root (the
// WordPress root), base ("" for core, else "wp-content/plugins/<slug>"), sums {relative
// path: md5 or [md5...]}. Core: PHP files that differ, and PHP files in wp-admin and
// wp-includes that are not in the list. Plugin: PHP files that differ or are unknown.
func detectWPVerify(payload map[string]any) (map[string]any, error) {
	username := str(payload, "username")
	home, err := cleanManagedHome(str(payload, "homeDir"))
	if err != nil {
		return nil, err
	}
	if err := panelUserHome(username, home); err != nil {
		return nil, err
	}
	root := filepath.Clean(str(payload, "root"))
	if !strings.HasPrefix(root, home+"/") || strings.ContainsAny(root, "\n\x00") {
		return nil, errors.New("invalid root")
	}
	base := str(payload, "base")
	slug := strings.TrimPrefix(base, "wp-content/plugins/")
	if base != "" && (slug == base || !slugRE.MatchString(slug)) {
		return nil, errors.New("invalid base")
	}
	sums := map[string]map[string]bool{}
	raw, _ := payload["sums"].(map[string]any)
	for path, value := range raw {
		if strings.Contains(path, "..") {
			continue
		}
		set := map[string]bool{}
		switch v := value.(type) {
		case string:
			set[strings.ToLower(v)] = true
		case []any:
			for _, item := range v {
				if s, ok := item.(string); ok {
					set[strings.ToLower(s)] = true
				}
			}
		}
		sums[path] = set
	}
	if len(sums) == 0 {
		return nil, errors.New("no checksums")
	}
	walkRoot := root
	if base != "" {
		walkRoot = root + "/" + base
	}
	findings := []fileFinding{}
	checked := 0
	// Core lives in the root, wp-admin and wp-includes: uploads and the site's own folders
	// are not walked, so they cannot use up the entry limit.
	var skip func(string) bool
	if base == "" {
		skip = func(rel string) bool {
			top, _, _ := strings.Cut(rel, "/")
			return top != "wp-admin" && top != "wp-includes"
		}
	}
	err = walkPruned(walkRoot, 100000, skip, nil, func(e walkEntry) {
		if !phpExtRE.MatchString(e.name) || len(findings) >= 300 {
			return
		}
		if base == "" && !strings.HasPrefix(e.rel, "wp-admin/") && !strings.HasPrefix(e.rel, "wp-includes/") && strings.Contains(e.rel, "/") {
			return // wp-content and the site's own folders are not core
		}
		abs := walkRoot + "/" + e.rel
		want, known := sums[e.rel]
		if !known {
			// Top-level PHP files of the root other than core's are the site's own (wp-config.php),
			// except a wp-*.php name core does not ship: a common disguise.
			topWP := !strings.Contains(e.rel, "/") && strings.HasPrefix(strings.ToLower(e.rel), "wp-") &&
				strings.HasSuffix(strings.ToLower(e.rel), ".php") && e.rel != "wp-config.php" // not wp-cli.phar
			if base != "" || strings.Contains(e.rel, "/") || topWP {
				sev := "critical"
				if base != "" || topWP {
					sev = "warning" // a plugin or host may write its own cache or settings PHP
				}
				findings = append(findings, fileFinding{"wp-unknown-php", sev, "PHP file that is not part of the official release", abs, ""})
			}
			return
		}
		checked++
		got := fileMD5(e)
		if got != "" && !want[got] {
			findings = append(findings, fileFinding{"wp-modified", "critical", "File differs from the official release", abs, "md5 " + got})
		}
	})
	incomplete := err == errWalkLimit || len(findings) >= 300
	if err != nil && err != errWalkLimit {
		return nil, err
	}
	return map[string]any{"findings": findings, "checked": checked, "incomplete": incomplete}, nil
}

// detectWPHash is the detect.wphash operation. Payload: username, homeDir, root (the
// WordPress root), slug. It returns {files: {relative path: sha256}} of the plugin's PHP
// files, for the local baseline of a plugin wordpress.org has no checksums for (a premium
// plugin). otonod stores and compares; nothing is sent back here. At most 8000 PHP files,
// 100000 entries and 512 MB in all are read, else "incomplete" is set and the list is partial.
func detectWPHash(payload map[string]any) (map[string]any, error) {
	username := str(payload, "username")
	home, err := cleanManagedHome(str(payload, "homeDir"))
	if err != nil {
		return nil, err
	}
	if err := panelUserHome(username, home); err != nil {
		return nil, err
	}
	root := filepath.Clean(str(payload, "root"))
	if !strings.HasPrefix(root, home+"/") || strings.ContainsAny(root, "\n\x00") {
		return nil, errors.New("invalid root")
	}
	slug := str(payload, "slug")
	if !slugRE.MatchString(slug) || slug == "." || slug == ".." {
		return nil, errors.New("invalid slug")
	}
	files, incomplete, err := hashPluginTree(root+"/wp-content/plugins/"+slug, 8000)
	if err != nil {
		return nil, err
	}
	return map[string]any{"files": files, "incomplete": incomplete}, nil
}

// hashPluginTree hashes the PHP files below dir (walked without following symlinks), at
// most maxFiles of them; incomplete is true when a cap was hit.
func hashPluginTree(dir string, maxFiles int) (map[string]string, bool, error) {
	files := map[string]string{}
	incomplete := false
	var total int64
	err := walkNoFollow(dir, 100000, func(e walkEntry) {
		if !phpExtRE.MatchString(e.name) || incomplete {
			return
		}
		if len(files) >= maxFiles || total+e.size > 512<<20 || e.size > 64<<20 {
			incomplete = true // a huge plugin must not stall the daily scan
			return
		}
		total += e.size
		file, err := e.open()
		if err != nil {
			incomplete = true
			return
		}
		defer file.Close()
		h := sha256.New()
		if _, err := io.Copy(h, io.LimitReader(file, 64<<20)); err != nil {
			incomplete = true
			return
		}
		files[e.rel] = hex.EncodeToString(h.Sum(nil))
	})
	if err == errWalkLimit {
		return files, true, nil
	}
	return files, incomplete, err
}

var quarantineNameRE = regexp.MustCompile(`^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}-[^/\x00\n]{1,200}$`)

// detectQuarantine is the detect.quarantine operation. Payload: username, homeDir,
// action (quarantine or restore), path (the file), quarantined (restore: where it is).
// The move runs as the account user, so a symlink can only reach the user's own files.
func detectQuarantine(payload map[string]any) (map[string]any, error) {
	username := str(payload, "username")
	home, err := cleanManagedHome(str(payload, "homeDir"))
	if err != nil {
		return nil, err
	}
	if err := panelUserHome(username, home); err != nil {
		return nil, err
	}
	path := filepath.Clean(str(payload, "path"))
	if !strings.HasPrefix(path, home+"/") || strings.ContainsAny(path, "\n\x00") || strings.Contains(path, "/.otono-quarantine/") {
		return nil, errors.New("invalid path")
	}
	folder := home + "/.otono-quarantine"
	run := func(args ...string) (string, error) {
		return userRun(username, home, 30*time.Second, "", nil, args...)
	}
	switch str(payload, "action") {
	case "quarantine":
		file, info, err := openRegular(path)
		if err != nil {
			return nil, err
		}
		h := sha256.New()
		_, _ = io.Copy(h, io.LimitReader(file, 256<<20))
		file.Close()
		suffix, err := randomSecret()
		if err != nil {
			return nil, err
		}
		name := filepath.Base(path)
		for len(name) > 150 { // the quarantine name must stay under NAME_MAX and the restore pattern
			_, size := utf8.DecodeLastRuneInString(name)
			name = name[:len(name)-size]
		}
		target := folder + "/" + time.Now().UTC().Format("20060102T150405Z") + "-" + suffix[:8] + "-" + name
		if out, err := run("mkdir", "-p", "--", folder); err != nil {
			return nil, fmt.Errorf("quarantine folder: %s", lastLines(out, 2))
		}
		if out, err := run("chmod", "700", "--", folder); err != nil {
			return nil, fmt.Errorf("quarantine folder: %s", lastLines(out, 2))
		}
		if out, err := run("mv", "-n", "-T", "--", path, target); err != nil {
			return nil, fmt.Errorf("move: %s", lastLines(out, 2))
		}
		if _, err := os.Lstat(path); err == nil {
			return nil, errors.New("the file was not moved")
		}
		_, _ = run("chmod", "000", "--", target) // no reading or including it from the site
		return map[string]any{"quarantined": target, "path": path, "sha256": hex.EncodeToString(h.Sum(nil)),
			"size": info.Size(), "mode": fmt.Sprintf("%04o", info.Mode().Perm())}, nil
	case "restore":
		from := filepath.Clean(str(payload, "quarantined"))
		if filepath.Dir(from) != folder || !quarantineNameRE.MatchString(filepath.Base(from)) {
			return nil, errors.New("invalid quarantine path")
		}
		mode := str(payload, "mode")
		if !regexp.MustCompile(`^0[0-7]{3}$`).MatchString(mode) {
			mode = "0644"
		}
		if _, err := os.Lstat(path); err == nil {
			return nil, errors.New("a file already exists at the original path")
		}
		if out, err := run("chmod", mode, "--", from); err != nil {
			return nil, fmt.Errorf("chmod: %s", lastLines(out, 2))
		}
		if out, err := run("mv", "-n", "-T", "--", from, path); err != nil {
			return nil, fmt.Errorf("move: %s", lastLines(out, 2))
		}
		if _, err := os.Lstat(from); err == nil {
			return nil, errors.New("the file was not moved back (a file exists at the original path)")
		}
		return map[string]any{"restored": path}, nil
	}
	return nil, errors.New("action must be quarantine or restore")
}
