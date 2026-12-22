package main

// Live .htaccess for OpenLiteSpeed. OLS reads a site's .htaccess rewrite rules once
// (autoLoadHtaccess) and keeps them until it restarts; it never notices an edit. This loop
// fingerprints every .htaccess under each OLS site's document root and, when one changed,
// appeared or went away, gracefully reloads OLS: an edit is live within 10 to 40 seconds.
// The roots are walked when the kernel reports a change (ols_htaccess_events.go) and every
// olsHtaccessFullWalk anyway; without kernel events, on every tick.
// Reloads are at most one per 30 s, and each account has its own budget of them: one that
// rewrites its .htaccess in a loop then waits, and cannot keep the server reloading for everyone.

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	olsHtaccessEvery     = 10 * time.Second
	olsHtaccessMinReload = 30 * time.Second
	olsHtaccessFullWalk  = time.Minute // for changes without an event: a swapped symlink above a root, a hard link
	// An account may cause this many reloads in a row, and then one more every olsHtaccessRefill.
	olsHtaccessBurst   = 20
	olsHtaccessRefill  = 3 * time.Minute
	olsHtaccessMaxWalk = 200000 // entries per site and tick; the rest of a huge tree is not seen
)

// Folders that can be huge: only their own .htaccess is looked at (it is often "Deny from
// all"), not the tree below.
// shortcut: an .htaccess deeper inside one of them goes live with the next change elsewhere.
var htaccessSkipDirs = map[string]bool{"node_modules": true, ".git": true, "vendor": true, "cache": true}

// olsHtaccessStateFile keeps the fingerprints OLS was last loaded with across agent restarts:
// an edit made while the agent was down (every deploy) is then still seen.
var olsHtaccessStateFile = "/var/lib/otono-agent/ols-htaccess.state"

// olsHtaccessFailure is why the last reload for a changed .htaccess failed, "" when it worked. The
// monitoring reads it (metrics.snapshot) and tells the administrator.
var olsHtaccessFailure atomic.Pointer[string]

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

// olsSiteState is one site's .htaccess files as OLS was, or would be, loaded with.
type olsSiteState struct{ user, print string }

// olsHtaccessState is the state of every OLS site by domain, or nil when OLS is not in use. Each
// document root goes to watch before it is walked.
func olsHtaccessState(watch func(root string)) map[string]olsSiteState {
	if !olsInstalled() || !olsInUse() {
		return nil
	}
	state := map[string]olsSiteState{}
	for _, site := range olsSites() {
		// Resolve links in the path first: a document root (or a folder above it) swapped for a
		// link must still lead into /home or /home2, or the site is not walked.
		root, err := filepath.EvalSymlinks(filepath.Clean(site.Root))
		if err != nil || (!strings.HasPrefix(root, "/home/") && !strings.HasPrefix(root, "/home2/")) {
			continue
		}
		watch(root)
		state[site.Domain] = olsSiteState{site.User, htaccessFingerprint(root)}
	}
	return state
}

// olsHtaccessStored reads the state file: the fingerprint per domain. A file written before there was
// one per site gives an entry that matches no site, so everything is loaded once more.
func olsHtaccessStored(raw []byte) map[string]string {
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil
	}
	var last map[string]string
	if json.Unmarshal(raw, &last) != nil || last == nil {
		last = map[string]string{"": ""}
	}
	return last
}

// olsHtaccessChanged lists the accounts with a site that differs from what OLS was loaded with, a new
// site included. A site that went away needs no reload.
func olsHtaccessChanged(last map[string]string, now map[string]olsSiteState) []string {
	users := []string{}
	for domain, site := range now {
		if last[domain] != site.print && !slices.Contains(users, site.user) {
			users = append(users, site.user)
		}
	}
	slices.Sort(users)
	return users
}

// reloadBudget counts the reloads each account caused.
type reloadBudget map[string]struct {
	used float64
	at   time.Time
}

// take charges one reload to every account that has some left, and says whether any had. The others'
// changes wait: they go live with the next reload, or when their own budget has filled up again.
func (b reloadBudget) take(users []string, now time.Time) bool {
	due := false
	for _, u := range users {
		entry := b[u]
		entry.used = max(0, entry.used-float64(now.Sub(entry.at))/float64(olsHtaccessRefill))
		entry.at = now
		if entry.used <= olsHtaccessBurst-1 {
			entry.used++
			due = true
		}
		b[u] = entry
	}
	return due
}

// olsHtaccessWatch reloads OLS when any site's .htaccess changed since OLS was last loaded
// with them. With no stored state the first tick only records. A reload never runs while a
// config change holds olsMu. A change that cannot be loaded now (OLS stopped, the last reload
// too recent, no budget left) stays a change and is looked at again on the next tick.
func olsHtaccessWatch() {
	stored, _ := os.ReadFile(olsHtaccessStateFile)
	last := olsHtaccessStored(stored)
	keep := func(state map[string]olsSiteState) {
		if state == nil {
			last = nil
			_ = os.Remove(olsHtaccessStateFile)
			return
		}
		last = map[string]string{}
		for domain, site := range state {
			last[domain] = site.print
		}
		raw, _ := json.Marshal(last)
		if err := writeFileAtomic(olsHtaccessStateFile, append(raw, '\n'), 0600); err != nil {
			log.Printf("ols htaccess state: %v", err)
		}
	}
	var events *htaccessEvents
	var reloaded, walked time.Time
	noEvents := false // tried and refused: not asked again before the agent restarts
	watch := func(root string) {
		if events == nil && !noEvents {
			var err error
			if events, err = newHtaccessEvents(); err != nil {
				log.Printf("ols htaccess: no kernel events, every document root is walked every %s: %v", olsHtaccessEvery, err)
				noEvents = true
			}
		}
		if events != nil && !events.dead.Load() {
			if err := events.watch(root); err != nil {
				log.Printf("ols htaccess: no kernel events for %s, every document root is walked every %s: %v", root, olsHtaccessEvery, err)
				events.dead.Store(true)
			}
		}
	}
	budget := reloadBudget{}
	empty, waiting := 0, false
	for range time.Tick(olsHtaccessEvery) {
		if events != nil && !events.dead.Load() && !waiting && empty == 0 && time.Since(walked) < olsHtaccessFullWalk && !events.changed.Load() {
			continue
		}
		if events != nil {
			events.changed.Store(false) // before the walk: a change during it is seen on the next tick
		}
		now := olsHtaccessState(watch)
		if now == nil {
			// One tick without an answer (the stack file being rewritten) must not drop the
			// state: an edit made meanwhile would then never be loaded.
			if empty++; empty >= 6 {
				if last != nil {
					keep(nil)
				}
				if events != nil {
					events.close()
					events = nil
				}
				olsHtaccessFailure.Store(nil)
			}
			continue
		}
		empty, walked = 0, time.Now()
		if last == nil {
			keep(now)
			continue
		}
		changed := olsHtaccessChanged(last, now)
		if waiting = len(changed) > 0; !waiting {
			if len(now) != len(last) {
				keep(now) // a site went away
			}
			olsHtaccessFailure.Store(nil) // the change that failed is gone, or was taken back
			continue
		}
		if !olsRunning() || time.Since(reloaded) < olsHtaccessMinReload || !budget.take(changed, time.Now()) {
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
			why := fmt.Sprintf("changed .htaccess files are not live: OpenLiteSpeed did not reload (%s)", lastLines(out+"\n"+err.Error(), 2))
			olsHtaccessFailure.Store(&why)
			log.Printf("ols htaccess: %s", why)
			continue
		}
		olsHtaccessFailure.Store(nil)
		keep(now)
		waiting = false
	}
}
