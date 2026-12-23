package main

// Updating the agent of a server that is not the panel's own (docs/REMOTE_NODES.md). The
// panel asks for its own version; the bundle is the same signed release the panel installed,
// of which a node takes the programs it has (the agent, the mail filter), never otonod.

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"otonopanel/v3/internal/selfupdate"
)

// roleFile is written by install.sh: "node" on a server that joined a panel.
var roleFile = "/etc/otono/role"

// isNode reports whether this server belongs to a panel that runs elsewhere.
func isNode() bool {
	raw, _ := os.ReadFile(roleFile)
	return strings.TrimSpace(string(raw)) == "node"
}

// nodeUpdate is the op node.update: stage the signed release of exactly the wanted version
// and start the helper that installs it.
func nodeUpdate(payload map[string]any) (map[string]any, error) {
	if !isNode() {
		return nil, errors.New("this server runs the panel itself: it is updated with the panel")
	}
	end, err := beginUpdate()
	if err != nil {
		return nil, err
	}
	defer end()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	base, err := selfupdate.BaseURL(str(payload, "url"))
	if err != nil {
		return nil, err
	}
	m, err := selfupdate.Fetch(ctx, base)
	if err != nil {
		return nil, fmt.Errorf("update manifest: %w", err)
	}
	from := selfupdate.Version
	// Never ahead of the panel: it asks for the version it runs.
	if want := str(payload, "version"); want != m.Version {
		return nil, fmt.Errorf("the update URL offers %s, the panel runs %s", m.Version, want)
	}
	if !selfupdate.Newer(m.Version, from) {
		return nil, fmt.Errorf("%s is not newer than the installed %s", m.Version, from)
	}
	if err := os.MkdirAll(updateRoot, 0700); err != nil {
		return nil, err
	}
	stage := filepath.Join(updateRoot, "stage-"+m.Version)
	_ = os.RemoveAll(stage)
	if err := os.MkdirAll(filepath.Join(stage, "bin"), 0700); err != nil {
		return nil, err
	}
	if err := stageBundle(ctx, base, m, stage); err != nil {
		_ = os.RemoveAll(stage)
		return nil, err
	}
	packages, err := prepareRelease(payload, stage)
	if err != nil {
		_ = os.RemoveAll(stage)
		return nil, err
	}
	backup := filepath.Join(updateRoot, "backup-"+time.Now().UTC().Format("20060102-150405"))
	fail := func(err error) (map[string]any, error) {
		_ = os.RemoveAll(stage)
		_ = os.RemoveAll(backup)
		return nil, err
	}
	if err := backupBinaries(backup); err != nil {
		return fail(fmt.Errorf("backup before update: %w", err))
	}
	// The running, known good image: see panelUpdate.
	if err := copyBinary("/proc/self/exe", updateHelper); err != nil {
		return fail(fmt.Errorf("update helper: %w", err))
	}
	st := updateStatus{State: "applying", From: from, To: m.Version, Backup: backup, Started: time.Now().UTC().Format(time.RFC3339), Message: "installing"}
	if err := writeUpdateStatus(st); err != nil {
		return fail(err)
	}
	unit := "otono-node-update-" + time.Now().UTC().Format("20060102150405")
	if out, err := exec.Command("systemd-run", "--unit="+unit, "--collect", "--quiet", "--", updateHelper, "update-apply-node", stage, backup, from, m.Version).CombinedOutput(); err != nil {
		st.State, st.Message, st.Finished = "not_applied", "could not start the update: "+strings.TrimSpace(string(out)), time.Now().UTC().Format(time.RFC3339)
		_ = writeUpdateStatus(st)
		return fail(errors.New(st.Message))
	}
	pruneUpdates(stage)
	return map[string]any{"from": from, "to": m.Version, "packages": packages}, nil
}

// nodeUpdateApply runs as "otono-agent update-apply-node STAGE BACKUP FROM TO" in its own
// unit, because it restarts this agent.
func nodeUpdateApply(stage, backup, from, to string) {
	log.SetFlags(log.LstdFlags | log.LUTC)
	st, _ := readUpdateStatus()
	st.From, st.To, st.Backup = from, to, backup
	time.Sleep(5 * time.Second) // the panel gets its answer first
	restart := func() { _ = exec.Command("systemctl", "restart", "otono-agent").Run() }
	healthy := func(version string) bool {
		for range 40 {
			time.Sleep(3 * time.Second)
			if agentVersion() == version {
				return true
			}
		}
		return false
	}
	undoFiles, err := installReleaseFiles(filepath.Join(stage, "system", "files"), backup, "", reloadSystemFiles)
	if err != nil {
		undoFiles()
		st.State, st.Message = "not_applied", "not updated, "+from+" keeps running: "+err.Error()
	} else {
		st.State, st.Message = installNodeBinaries(filepath.Join(stage, "bin"), backup, "/usr/local/bin", from, to, restart, healthy, undoFiles)
	}
	st.Finished = time.Now().UTC().Format(time.RFC3339)
	if err := writeUpdateStatus(st); err != nil {
		log.Printf("update status: %v", err)
	}
	if st.State == "ok" {
		_ = os.RemoveAll(stage)
	}
	log.Printf("agent update %s -> %s: %s: %s", from, to, st.State, st.Message)
}

// installNodeBinaries puts the staged programs this server already has into bin and checks
// that the agent then runs the new version; if not, the saved ones and the old service files
// (undoFiles) come back. It returns
// the state ("ok", "rolled_back", "failed") and what to tell the administrator.
func installNodeBinaries(staged, backup, bin, from, to string, restart func(), healthy func(version string) bool, undoFiles func()) (state, message string) {
	var err error
	for name := range selfupdate.Files {
		// Only what is installed: a node has no otonod, and may have no mail filter.
		if _, missing := os.Stat(filepath.Join(bin, name)); missing != nil {
			continue
		}
		if _, missing := os.Stat(filepath.Join(staged, name)); missing != nil {
			continue
		}
		if err = copyBinary(filepath.Join(staged, name), filepath.Join(bin, name)); err != nil {
			break
		}
	}
	if err == nil {
		restart()
		if healthy(to) {
			return "ok", "updated to " + to
		}
		err = errors.New("the agent did not report " + to + " within two minutes")
	}
	for name := range selfupdate.Files {
		if _, saved := os.Stat(filepath.Join(backup, name)); saved == nil {
			if restoreErr := copyBinary(filepath.Join(backup, name), filepath.Join(bin, name)); restoreErr != nil {
				log.Printf("restore %s: %v", name, restoreErr)
			}
		}
	}
	undoFiles()
	restart()
	if healthy(from) {
		return "rolled_back", err.Error() + "; restored " + from
	}
	return "failed", err.Error() + "; the agent does not answer as " + from + " either; restore by hand from " + backup
}
