// LiteSpeed Cache: the page cache of LiteSpeed Enterprise and OpenLiteSpeed, per site
// (docs/LITESPEED.md).
//
// Every site with the cache on has its own folder in lscacheRoot. The folder belongs to the web
// server's user, and only root and the web server's group get through lscacheRoot, so one
// account never reads the stored pages of another. Off is written into the site's config too:
// without a line, LiteSpeed would use the server's default, and OpenLiteSpeed's default keeps
// the pages of all sites in one shared folder.

package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// lscacheRoot is a variable for the tests only.
var lscacheRoot = "/var/cache/otono-lscache"

const lscacheMaxSites = 5000 // in one request

var (
	lscacheNameRE     = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	lscacheOLSUserRE  = regexp.MustCompile(`(?m)^user[ \t]+(\S+)[ \t]*$`)
	lscacheOLSGroupRE = regexp.MustCompile(`(?m)^group[ \t]+(\S+)[ \t]*$`)
	lscacheXMLUserRE  = regexp.MustCompile(`<user>([^<]*)</user>`)
	lscacheXMLGroupRE = regexp.MustCompile(`<group>([^<]*)</group>`)
	olsCacheModuleRE  = regexp.MustCompile(`(?m)^[ \t]*module[ \t]+cache[ \t]*\{([^}]*)\}`)
	olsCacheOffRE     = regexp.MustCompile(`(?m)^[ \t]*(ls_enabled|enabled)[ \t]+0[ \t]*$`)
)

// lscacheStack: the stack's front server is one of the two LiteSpeeds.
func lscacheStack(stack string) bool { return stack == "lsws" || stack == "openlitespeed" }

// lscacheDir is the cache folder of a site; the name is checked, as it goes into configs.
func lscacheDir(domain string) (string, error) {
	if !domainRE.MatchString(domain) {
		return "", fmt.Errorf("invalid domain %q", domain)
	}
	return filepath.Join(lscacheRoot, strings.ReplaceAll(domain, ".", "_")), nil
}

// lscacheLines are a site's cache lines for its stack; dir is "" for off.
func lscacheLines(stack, dir string) string {
	switch {
	case stack == "lsws" && dir != "":
		return "    <IfModule LiteSpeed>\n        CacheRoot " + dir + "\n        CacheEngine on\n    </IfModule>\n"
	case stack == "lsws":
		return "    <IfModule LiteSpeed>\n        CacheEngine off\n    </IfModule>\n"
	case stack == "openlitespeed" && dir != "":
		// Only pages whose answer (or .htaccess) asks for it are stored: enableCache 1 would
		// store every page, also those made for one visitor.
		return "module cache {\n  ls_enabled              1\n  storagePath             " + dir + "\n  checkPublicCache        1\n  checkPrivateCache       1\n  enableCache             0\n  enablePrivateCache      0\n}\n\n"
	case stack == "openlitespeed":
		return "module cache {\n  ls_enabled              0\n}\n\n"
	}
	return ""
}

// lscacheOwner reads the user and group the web server runs as from its main config.
func lscacheOwner(stack, config string) (userName, groupName string, err error) {
	userRE, groupRE := lscacheOLSUserRE, lscacheOLSGroupRE
	if stack == "lsws" {
		userRE, groupRE = lscacheXMLUserRE, lscacheXMLGroupRE
	}
	u, g := userRE.FindStringSubmatch(config), groupRE.FindStringSubmatch(config)
	if u == nil || g == nil {
		return "", "", errors.New("LiteSpeed's configuration names no user and group")
	}
	userName, groupName = strings.TrimSpace(u[1]), strings.TrimSpace(g[1])
	if !lscacheNameRE.MatchString(userName) || !lscacheNameRE.MatchString(groupName) || userName == "root" || groupName == "root" {
		return "", "", errors.New("LiteSpeed's configuration names an unusable user or group")
	}
	return userName, groupName, nil
}

// shortcut: a site's cache has no size limit and is outside the account's quota (the files are the
// web server's), add one when a cache fills a disk: NGINX's has max_size.

// lscachePrepare makes the cache folder of a site and returns its path.
func lscachePrepare(stack, domain string) (string, error) {
	dir, err := lscacheDir(domain)
	if err != nil {
		return "", err
	}
	path := olsConf
	if stack == "lsws" {
		path = lswsXML
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	userName, groupName, err := lscacheOwner(stack, string(raw))
	if err != nil {
		return "", err
	}
	u, err := user.Lookup(userName)
	if err != nil {
		return "", err
	}
	g, err := user.LookupGroup(groupName)
	if err != nil {
		return "", err
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(g.Gid)
	return dir, lscacheMakeDir(dir, uid, gid)
}

// lscacheMakeDir makes lscacheRoot (root, entered by the web server's group only) and one site's
// folder in it (the web server's). Only root can put something in lscacheRoot, so a name checked
// there stays what it is.
func lscacheMakeDir(dir string, uid, gid int) error {
	for _, d := range []struct {
		path string
		uid  int
		mode os.FileMode
	}{{lscacheRoot, 0, 0710}, {dir, uid, 0770 | os.ModeSetgid}} {
		if err := os.Mkdir(d.path, 0700); err != nil && !os.IsExist(err) {
			return err
		}
		if info, err := os.Lstat(d.path); err != nil || !info.IsDir() {
			return fmt.Errorf("%s is not a folder", d.path)
		}
		if err := os.Lchown(d.path, d.uid, gid); err != nil {
			return err
		}
		if err := os.Chmod(d.path, d.mode); err != nil { // the agent's umask is 0077
			return err
		}
	}
	return nil
}

// lscacheSettle ends a site.apply. The pages stored before it may come from another document
// root, PHP version or stack, so the site starts with an empty cache. A site without the cache
// loses its folder, except during a stack switch: a rollback brings back a config that names it.
func lscacheSettle(domain string, on bool) {
	var err error
	if on || webStackSwitching.Load() {
		_, err = lscacheEmpty(domain)
	} else {
		err = lscacheRemove(domain)
	}
	if err != nil {
		log.Printf("LiteSpeed cache of %s: %v", domain, err)
	}
}

// lscacheRemove deletes a site's cache folder.
func lscacheRemove(domain string) error {
	dir, err := lscacheDir(domain)
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(lscacheRoot)
	if os.IsNotExist(err) {
		return nil
	} else if err != nil {
		return err
	}
	defer root.Close()
	return root.RemoveAll(filepath.Base(dir))
}

// lscacheEmpty deletes the stored pages of a site and returns how many files went. Folders stay,
// as a running LiteSpeed keeps them open; so do names with a leading dot, its own records of the
// store. A page whose file is gone is made again. os.Root keeps every step inside the folder, and
// a symlink is removed itself, never followed.
func lscacheEmpty(domain string) (int, error) {
	dir, err := lscacheDir(domain)
	if err != nil {
		return 0, err
	}
	info, err := os.Lstat(dir)
	if os.IsNotExist(err) {
		return 0, nil
	} else if err != nil {
		return 0, err
	}
	if !info.IsDir() {
		return 0, fmt.Errorf("%s is not a folder", dir)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return 0, err
	}
	defer root.Close()
	removed := 0
	var failed error
	_ = fs.WalkDir(root.FS(), ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if !errors.Is(err, fs.ErrNotExist) { // the server removes old pages meanwhile
				failed = err
			}
			return nil
		}
		if d.IsDir() || strings.HasPrefix(d.Name(), ".") {
			return nil
		}
		if err := root.Remove(filepath.FromSlash(path)); err == nil {
			removed++
		} else if !errors.Is(err, fs.ErrNotExist) {
			failed = err
		}
		return nil
	})
	return removed, failed
}

// olsCacheModule reads the cache module's state from httpd_config.conf: the module is built into
// OpenLiteSpeed and works when the config has its block without "ls_enabled 0".
func olsCacheModule(config string) (present, on bool) {
	m := olsCacheModuleRE.FindStringSubmatch(config)
	return m != nil, m != nil && !olsCacheOffRE.MatchString(m[1])
}

// lscacheDomains reads {domains: [...]} of a payload.
func lscacheDomains(payload map[string]any) ([]string, error) {
	domains := stringList(payload["domains"])
	if len(domains) > lscacheMaxSites {
		return nil, errors.New("too many sites in one request")
	}
	for _, domain := range domains {
		if !domainRE.MatchString(domain) {
			return nil, fmt.Errorf("invalid domain %q", domain)
		}
	}
	return domains, nil
}

// lscacheSizes is the disk use of cache folders by folder name; nil when du took too long.
func lscacheSizes(dirs []string) map[string]int64 {
	sizes := map[string]int64{}
	if len(dirs) == 0 {
		return sizes
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	// A file that goes while du counts makes it exit 1: the lines it printed still hold.
	out, _ := exec.CommandContext(ctx, "du", append([]string{"-s", "-x", "-B1", "--"}, dirs...)...).Output()
	if ctx.Err() != nil {
		return nil
	}
	for _, line := range strings.Split(string(out), "\n") {
		size, path, ok := strings.Cut(line, "\t")
		if n, err := strconv.ParseInt(size, 10, 64); ok && err == nil {
			sizes[filepath.Base(path)] = n
		}
	}
	return sizes
}

// lscacheOp is the "lscache" operation.
//
//	status {domains}         the cache module and the size of these sites' caches
//	purge  {domains} | {all} empties those caches
func lscacheOp(payload map[string]any) (map[string]any, error) {
	domains, err := lscacheDomains(payload)
	if err != nil {
		return nil, err
	}
	switch str(payload, "action") {
	case "status":
		stack := currentStack()
		result := map[string]any{"stack": stack, "root": lscacheRoot}
		if stack == "openlitespeed" {
			raw, err := os.ReadFile(olsConf)
			if err != nil {
				return nil, err
			}
			result["modulePresent"], result["moduleOn"] = olsCacheModule(string(raw))
		}
		dirs, names := []string{}, map[string]string{}
		for _, domain := range domains {
			dir, err := lscacheDir(domain)
			if err != nil {
				return nil, err
			}
			if info, err := os.Lstat(dir); err == nil && info.IsDir() {
				dirs = append(dirs, dir)
				names[filepath.Base(dir)] = domain
			}
		}
		if found := lscacheSizes(dirs); found != nil {
			sizes := map[string]int64{}
			for name, size := range found {
				sizes[names[name]] = size
			}
			result["sizes"] = sizes
		}
		return result, nil
	case "purge":
		if boolValue(payload, "all") {
			entries, err := os.ReadDir(lscacheRoot)
			if err != nil && !os.IsNotExist(err) {
				return nil, err
			}
			for _, e := range entries {
				// The folder name gives the domain back: a domain has no underscore.
				if domain := strings.ReplaceAll(e.Name(), "_", "."); e.IsDir() && domainRE.MatchString(domain) {
					domains = append(domains, domain)
				}
			}
		}
		files := 0
		for _, domain := range domains {
			n, err := lscacheEmpty(domain)
			files += n
			if err != nil {
				return nil, fmt.Errorf("the cache of %s was not emptied: %w", domain, err)
			}
		}
		return map[string]any{"sites": len(domains), "files": files}, nil
	}
	return nil, errors.New("unknown LiteSpeed cache action")
}
