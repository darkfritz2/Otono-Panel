package main

// /opt/otono-v3 belonged to the panel's user, source tree and root-run scripts included. New
// servers get it right from install.sh; this brings older ones to the same rights.

import (
	"log"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const panelFolder = "/opt/otono-v3"

// panelStateDirs are the folders in panelFolder otonod writes to.
var panelStateDirs = []string{"state", "panel-tls", "lsadmin-gate"}

// securePanelFolder waits until otonod uses its state folder and then gives the rest to root.
// It starts late, so a deploy that rolls back to an older otonod finds the folder as it was.
func securePanelFolder() {
	for {
		time.Sleep(10 * time.Minute)
		done, err := takePanelFolder(panelFolder)
		if err != nil {
			log.Printf("rights of %s: %v", panelFolder, err)
		}
		if done {
			return
		}
	}
}

// takePanelFolder reports true when there is nothing (more) to do.
func takePanelFolder(folder string) (bool, error) {
	info, err := os.Lstat(folder)
	if err != nil || !info.IsDir() {
		return true, nil // a node without the panel
	}
	rootOwns := func(info os.FileInfo) bool {
		st, ok := info.Sys().(*syscall.Stat_t)
		return ok && st.Uid == 0
	}
	entries, err := os.ReadDir(folder)
	if err != nil {
		return false, err
	}
	left := !rootOwns(info) // what is in it counts too: an earlier run may have been cut off
	for _, entry := range entries {
		if info, err := entry.Info(); err == nil && !slices.Contains(panelStateDirs, entry.Name()) && !rootOwns(info) {
			left = true
		}
	}
	if !left {
		return true, nil
	}
	if !fileExists(filepath.Join(folder, "state", "recovery-admins.json")) {
		return false, nil // an otonod from before the state folder still writes to the top
	}
	owner, err := user.Lookup("otono")
	if err != nil {
		return false, err
	}
	uid, _ := strconv.Atoi(owner.Uid)
	gid, _ := strconv.Atoi(owner.Gid)
	// The top folder first: from then on the panel's user cannot swap what is in it.
	if err := os.Lchown(folder, 0, gid); err != nil {
		return false, err
	}
	if err := os.Chmod(folder, 0750); err != nil {
		return false, err
	}
	for _, name := range panelStateDirs {
		dir := filepath.Join(folder, name)
		// lsadmin-gate is made on first use, which otonod can no longer do itself.
		if err := os.Mkdir(dir, 0700); err == nil {
			if err := os.Lchown(dir, uid, gid); err != nil {
				return false, err
			}
		}
	}
	if entries, err = os.ReadDir(folder); err != nil { // again: nothing can change it now
		return false, err
	}
	for _, entry := range entries {
		if entry.IsDir() && slices.Contains(panelStateDirs, entry.Name()) {
			continue
		}
		// -h -P: a link is changed itself, never followed.
		if out, err := exec.Command("chown", "-R", "-h", "-P", "root:otono", "--", filepath.Join(folder, entry.Name())).CombinedOutput(); err != nil {
			return false, &os.PathError{Op: "chown " + strings.TrimSpace(string(out)), Path: entry.Name(), Err: err}
		}
		if entry.Type()&os.ModeSymlink != 0 {
			continue // chmod would follow it
		}
		// The group is still the panel's: it reads, and must not write.
		if out, err := exec.Command("chmod", "-R", "g-w,o-w", "--", filepath.Join(folder, entry.Name())).CombinedOutput(); err != nil {
			return false, &os.PathError{Op: "chmod " + strings.TrimSpace(string(out)), Path: entry.Name(), Err: err}
		}
	}
	// The old copy of the administrators' password hashes; the state folder has the live one.
	_ = os.Remove(filepath.Join(folder, "recovery-admins.json"))
	log.Printf("%s now belongs to root; otonod keeps %s", folder, strings.Join(panelStateDirs, ", "))
	return true, nil
}
