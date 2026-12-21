package main

// Live .htaccess for OpenLiteSpeed. OLS reads a site's .htaccess rewrite rules once
// (autoLoadHtaccess) and keeps them until it restarts; it never notices an edit. This loop
// fingerprints every .htaccess under each OLS site's document root and, when one changed,
// appeared or went away, gracefully reloads OLS: an edit is live within 10 to 30 seconds.
// Reloads are at most one per 30 s, so an account that rewrites .htaccess in a loop cannot
// keep the server reloading for everyone.
// shortcut: walks every document root each tick (capped per site); fine for tens of sites,
// for hundreds use inotify watches instead.

import (
	"crypto/sha256"
	"fmt"
	"io/fs"
	"log"
	"path/filepath"
	"strings"
	"time"
)

const (
	olsHtaccessEvery     = 10 * time.Second
	olsHtaccessMinReload = 30 * time.Second
	olsHtaccessMaxWalk   = 200000 // entries per site and tick; the rest of a huge tree is not seen
)

// Folders that hold no site .htaccess worth a reload, and can be huge.
var htaccessSkipDirs = map[string]bool{"node_modules": true, ".git": true, "vendor": true, "cache": true}

// htaccessFingerprint hashes path, size and mtime of every .htaccess below root. WalkDir uses
// lstat and never descends into a symlinked folder, so a link in a user's site cannot send
// this root-run walk elsewhere; nothing is opened or read.
func htaccessFingerprint(root string) string {
	h := sha256.New()
	seen := 0
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if seen++; seen > olsHtaccessMaxWalk {
			return fs.SkipAll
		}
		if err == nil && d.IsDir() && path != root && htaccessSkipDirs[d.Name()] {
			return fs.SkipDir
		}
		if err != nil {
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.Name() != ".htaccess" || !d.Type().IsRegular() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		fmt.Fprintf(h, "%s\x00%d\x00%d\n", path, info.Size(), info.ModTime().UnixNano())
		return nil
	})
	return fmt.Sprintf("%x", h.Sum(nil))
}

// olsHtaccessState is the fingerprint of all OLS sites, or "" when OLS is not in use.
func olsHtaccessState() string {
	if !olsInstalled() || !olsInUse() {
		return ""
	}
	h := sha256.New()
	for _, site := range olsSites() {
		// Resolve links in the path first: a document root (or a folder above it) swapped for a
		// link must still lead into /home or /home2, or the site is not walked.
		root, err := filepath.EvalSymlinks(filepath.Clean(site.Root))
		if err != nil || (!strings.HasPrefix(root, "/home/") && !strings.HasPrefix(root, "/home2/")) {
			continue
		}
		fmt.Fprintf(h, "%s\n", htaccessFingerprint(root))
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}

// olsHtaccessWatch reloads OLS when any site's .htaccess changed since the last tick. The
// first tick only records the state. A reload never runs while a config change holds olsMu.
func olsHtaccessWatch() {
	last := ""
	var reloaded time.Time
	for range time.Tick(olsHtaccessEvery) {
		now := olsHtaccessState()
		if now == "" {
			last = ""
			continue
		}
		if last != "" && now != last && olsRunning() {
			if time.Since(reloaded) < olsHtaccessMinReload {
				continue // keep last: the change is picked up once the pause is over
			}
			reloaded = time.Now() // a failed reload also waits, so failures do not loop every tick
			// The scan walks the trees: outside the lock.
			blocks := olsAccessRender()
			olsMu.Lock()
			undo := olsRefreshAccess(blocks) // password and deny rules (ols_access.go)
			out, err := olsReload()
			if err != nil && undo != nil {
				undo()
				_, _ = olsReload()
			}
			olsMu.Unlock()
			if err != nil {
				log.Printf("ols htaccess reload: %v %s", err, strings.TrimSpace(out))
				continue
			}
		}
		last = now
	}
}
