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
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	olsHtaccessEvery     = 10 * time.Second
	olsHtaccessMinReload = 30 * time.Second
	olsHtaccessMaxWalk   = 200000 // entries per site and tick; the rest of a huge tree is not seen
)

// Folders that can be huge: only their own .htaccess is looked at (it is often "Deny from
// all"), not the tree below.
// shortcut: an .htaccess deeper inside one of them goes live with the next change elsewhere.
var htaccessSkipDirs = map[string]bool{"node_modules": true, ".git": true, "vendor": true, "cache": true}

// olsHtaccessStateFile keeps the fingerprint OLS was last loaded with across agent restarts:
// an edit made while the agent was down (every deploy) is then still seen.
var olsHtaccessStateFile = "/var/lib/otono-agent/ols-htaccess.state"

var htaccessCapped sync.Map // roots whose tree is over olsHtaccessMaxWalk, logged once

// htaccessFingerprint hashes path, size, times and inode of every .htaccess below root (the
// change time too: an account can set the modification time back, not that one). WalkDir uses
// lstat and never descends into a symlinked folder, so a link in a user's site cannot send
// this root-run walk elsewhere; nothing is opened or read.
func htaccessFingerprint(root string) string {
	h := sha256.New()
	seen := 0
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if seen++; seen > olsHtaccessMaxWalk {
			if _, logged := htaccessCapped.LoadOrStore(root, true); !logged {
				log.Printf("ols htaccess: %s has more than %d entries; .htaccess files past them go live only with another change", root, olsHtaccessMaxWalk)
			}
			return fs.SkipAll
		}
		if err == nil && d.IsDir() && path != root && htaccessSkipDirs[d.Name()] {
			if info, err := os.Lstat(filepath.Join(path, ".htaccess")); err == nil && info.Mode().IsRegular() {
				htaccessStamp(h, filepath.Join(path, ".htaccess"), info)
			}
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
		htaccessStamp(h, path, info)
		return nil
	})
	return fmt.Sprintf("%x", h.Sum(nil))
}

func htaccessStamp(h io.Writer, path string, info fs.FileInfo) {
	var inode uint64
	var changed int64
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		inode, changed = st.Ino, st.Ctim.Nano()
	}
	fmt.Fprintf(h, "%s\x00%d\x00%d\x00%d\x00%d\n", path, info.Size(), info.ModTime().UnixNano(), changed, inode)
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

// olsHtaccessDue says whether a tick reloads OLS: the files differ from what OLS was loaded
// with, it runs, and the last reload is long enough ago. While it is false for a change, the
// caller keeps the old fingerprint, so the change is picked up later (also one made while OLS
// was stopped: the access blocks in its vhosts are ours to refresh).
func olsHtaccessDue(last, now string, running bool, sinceReload time.Duration) bool {
	return last != "" && now != "" && now != last && running && sinceReload >= olsHtaccessMinReload
}

// olsHtaccessWatch reloads OLS when any site's .htaccess changed since OLS was last loaded
// with them. With no stored state the first tick only records. A reload never runs while a
// config change holds olsMu.
func olsHtaccessWatch() {
	stored, _ := os.ReadFile(olsHtaccessStateFile)
	last := strings.TrimSpace(string(stored))
	keep := func(state string) {
		last = state
		if state == "" {
			_ = os.Remove(olsHtaccessStateFile)
		} else if err := writeFileAtomic(olsHtaccessStateFile, []byte(state+"\n"), 0600); err != nil {
			log.Printf("ols htaccess state: %v", err)
		}
	}
	var reloaded time.Time
	empty := 0
	for range time.Tick(olsHtaccessEvery) {
		now := olsHtaccessState()
		if now == "" {
			// One tick without an answer (the stack file being rewritten) must not drop the
			// state: an edit made meanwhile would then never be loaded.
			if empty++; empty >= 6 && last != "" {
				keep("")
			}
			continue
		}
		if empty = 0; last == "" {
			keep(now)
			continue
		}
		if !olsHtaccessDue(last, now, olsRunning(), time.Since(reloaded)) {
			continue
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
			// shortcut: only logged; the panel is not told that a change is not live yet.
			log.Printf("ols htaccess reload: %v %s", err, strings.TrimSpace(out))
			continue
		}
		keep(now)
	}
}
