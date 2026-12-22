package main

// Restoring the panel itself from a destination (op panel.restore): panel-restore.sh runs in a unit
// of its own, because it stops otonod and restarts this agent. The panel's database is replaced
// meanwhile, so the state is kept in files here, not in a job.

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"otonopanel/v3/deploy"
	"otonopanel/v3/internal/selfupdate"
)

const panelRestoreUnit = "otono-panel-restore"

// Vars so tests can point them at a temporary directory.
var (
	panelRestoreDir  = "/var/lib/otono/panel-restore"
	panelRestoreHold = "/var/lib/otono/backup-hold" // written and removed by panel-restore.sh
)

type panelRestoreState struct {
	Mode    string `json:"mode"` // restore, finish
	Name    string `json:"name"`
	Started string `json:"started"`
}

// panelRestoreStatus is what the page shows: the last run, its log, and whether scheduled backups
// are held.
func panelRestoreStatus() map[string]any {
	out := map[string]any{"held": fileExists(panelRestoreHold), "state": "none"}
	var st panelRestoreState
	raw, err := os.ReadFile(filepath.Join(panelRestoreDir, "state.json"))
	if err != nil || json.Unmarshal(raw, &st) != nil {
		return out
	}
	out["mode"], out["name"], out["started"] = st.Mode, st.Name, st.Started
	text, _ := os.ReadFile(filepath.Join(panelRestoreDir, "log"))
	out["log"] = lastLines(string(text), 60)
	out["ready"] = fileExists(filepath.Join(panelRestoreDir, st.Name)) // the copy is still here for the last step
	code, err := os.ReadFile(filepath.Join(panelRestoreDir, "exit"))
	switch {
	case err == nil && strings.TrimSpace(string(code)) == "0":
		out["state"] = "completed"
	case err == nil:
		out["state"] = "failed"
	case exec.Command("systemctl", "is-active", "--quiet", panelRestoreUnit).Run() == nil:
		out["state"] = "running"
	default:
		out["state"] = "failed" // the server stopped under it
	}
	return out
}

// panelRestoreCheck refuses a copy made by a newer panel: this one does not know its tables.
func panelRestoreCheck(path string) error {
	raw, found := archiveMember(path, "manifest.json", 64<<10, 0)
	var m struct{ Format, Version string }
	if !found || json.Unmarshal([]byte(raw), &m) != nil || m.Format != "otono-panel-backup" {
		return errors.New("not a panel backup, or it is damaged")
	}
	if selfupdate.Newer(m.Version, selfupdate.Version) {
		return fmt.Errorf("this backup is from panel version %s and this panel is %s: update this panel first", m.Version, selfupdate.Version)
	}
	return nil
}

// panelRestoreOp is the op panel.restore: status, start (with a destination and a name) or finish.
func panelRestoreOp(payload map[string]any) (map[string]any, error) {
	action := str(payload, "action")
	if action == "status" {
		return panelRestoreStatus(), nil
	}
	if action != "start" && action != "finish" {
		return nil, errors.New("unknown action")
	}
	serverToolMu.Lock()
	defer serverToolMu.Unlock()
	now := panelRestoreStatus()
	if now["state"] == "running" {
		return nil, errors.New("a panel restore is running")
	}
	if !fileExists(panelEnvFile) {
		return nil, errors.New("this server has no panel")
	}
	st := panelRestoreState{Mode: "restore", Name: str(payload, "name"), Started: time.Now().UTC().Format(time.RFC3339)}
	script := filepath.Join(panelRestoreDir, "panel-restore.sh")
	args := []string{script}
	if action == "finish" {
		st.Mode = "finish"
		st.Name, _ = now["name"].(string)
		args = append(args, "--finish")
	}
	if !remotePanelRE.MatchString(st.Name) {
		return nil, errors.New("no panel backup was restored here")
	}
	path := filepath.Join(panelRestoreDir, st.Name)
	if action == "start" {
		payload["action"] = "fetch"
		if _, err := backupDestination(payload); err != nil {
			return nil, err
		}
		// An encrypted copy is here decrypted now.
		st.Name = strings.TrimSuffix(st.Name, sealedSuffix)
		path = strings.TrimSuffix(path, sealedSuffix)
	} else if !fileExists(path) {
		return nil, errors.New("the panel backup is no longer on this server: use deploy/panel-restore.sh --finish with a copy of it")
	}
	if err := panelRestoreCheck(path); err != nil {
		return nil, err
	}
	// The recovery key is not in the backup: with the typed one the new server goes on encrypting.
	if key := recoveryKey(str(payload, "recoveryKey")); action == "start" && key != "" && !fileExists(panelSealKeyPath) {
		if err := writeFileAtomic(panelSealKeyPath, []byte(key+"\n"), 0600); err != nil {
			return nil, err
		}
	}
	if err := writeFileAtomic(script, deploy.PanelRestore, 0700); err != nil {
		return nil, err
	}
	for _, name := range []string{"exit", "log"} {
		if err := os.Remove(filepath.Join(panelRestoreDir, name)); err != nil && !os.IsNotExist(err) {
			return nil, err
		}
	}
	raw, _ := json.Marshal(st)
	if err := writeFileAtomic(filepath.Join(panelRestoreDir, "state.json"), raw, 0600); err != nil {
		return nil, err
	}
	// Every path here is fixed or matched remotePanelRE: nothing for the shell to read.
	command := fmt.Sprintf("umask 077; cd %s && /bin/bash %s >log 2>&1; echo $? >exit.new; mv exit.new exit", panelRestoreDir, strings.Join(append(args, path), " "))
	if out, err := runFor(30*time.Second, "systemd-run", "--unit="+panelRestoreUnit, "--collect", "--quiet", "--setenv=LC_ALL=C", "--setenv=HOME=/root", "--", "/bin/sh", "-c", command); err != nil {
		_ = os.WriteFile(filepath.Join(panelRestoreDir, "log"), []byte(out), 0600)
		_ = os.WriteFile(filepath.Join(panelRestoreDir, "exit"), []byte("1"), 0600)
		return nil, fmt.Errorf("start the restore: %s", lastLines(out, 2))
	}
	return map[string]any{"started": true}, nil
}
