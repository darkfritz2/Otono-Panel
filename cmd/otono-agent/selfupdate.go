package main

// Panel self-update on the control node. panel.update downloads a signed bundle,
// checks it, installs packages it is the first to need, backs up the binaries, and starts
// "otono-agent update-apply" in its own transient unit, because applying restarts
// this agent and otonod. The helper dumps the panel database, puts the new service files and
// programs in place and rolls back when the panel does not report the
// new version as healthy within two minutes.

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-sql-driver/mysql"

	"otonopanel/v3/internal/selfupdate"
)

const (
	updateRoot   = "/var/lib/otono/updates"
	updateHelper = "/usr/local/bin/otono-update-helper"
	panelEnvFile = "/etc/otono/v3.env"
)

var updateMu sync.Mutex

// updatePreparing: panel.update or node.update downloads or installs packages; the update itself has not begun.
var updatePreparing atomic.Bool

// beginUpdate takes the only place for an update; end gives it back. An upgrade of MariaDB takes its
// own lock and then looks at updatePreparing, so of the two only one can go on.
func beginUpdate() (end func(), err error) {
	if !updateMu.TryLock() {
		return nil, errors.New("an update is already being prepared")
	}
	updatePreparing.Store(true)
	end = func() { updatePreparing.Store(false); updateMu.Unlock() }
	if updateApplying() {
		end()
		return nil, errors.New("an update is being applied")
	}
	if !mariadbUpgradeMu.TryLock() {
		end()
		return nil, errors.New("a MariaDB upgrade is being prepared: try again when it is over")
	}
	mariadbUpgradeMu.Unlock()
	if mariadbUpgrading() {
		end()
		return nil, errors.New("MariaDB is being upgraded: try again when it is over")
	}
	return end, nil
}

// updateStatus is the state of the last update, kept in status.json for the panel.
type updateStatus struct {
	State    string `json:"state"` // applying, ok, rolled_back, failed, not_applied
	From     string `json:"from"`
	To       string `json:"to"`
	Message  string `json:"message"`
	Backup   string `json:"backup"`
	Started  string `json:"started"`
	Finished string `json:"finished,omitempty"`
}

func readUpdateStatus() (updateStatus, bool) {
	var st updateStatus
	raw, err := os.ReadFile(filepath.Join(updateRoot, "status.json"))
	if err != nil || json.Unmarshal(raw, &st) != nil {
		return st, false
	}
	return st, true
}

// updateApplying: a panel update, or its rollback, runs now.
func updateApplying() bool {
	st, ok := readUpdateStatus()
	if !ok || st.State != "applying" {
		return false
	}
	started, err := time.Parse(time.RFC3339, st.Started)
	return err == nil && time.Since(started) < 45*time.Minute // dump 10 + health 2 + restore 15 + health 2, with margin
}

func writeUpdateStatus(st updateStatus) error {
	if err := os.MkdirAll(updateRoot, 0700); err != nil {
		return err
	}
	raw, _ := json.Marshal(st)
	tmp := filepath.Join(updateRoot, ".status.json.new")
	if err := os.WriteFile(tmp, raw, 0600); err != nil {
		return err
	}
	return renameSynced(tmp, filepath.Join(updateRoot, "status.json"))
}

// panelEnv reads the KEY=value lines of otonod's environment file.
func panelEnv() map[string]string {
	env := map[string]string{}
	f, err := os.Open(panelEnvFile)
	if err != nil {
		return env
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if key, value, ok := strings.Cut(line, "="); ok && !strings.HasPrefix(line, "#") {
			env[strings.TrimSpace(key)] = strings.Trim(strings.TrimSpace(value), `"'`)
		}
	}
	return env
}

// panelDBName returns the panel database name from the DSN in the environment file.
func panelDBName() (string, error) {
	cfg, err := mysql.ParseDSN(panelEnv()["OTONO_DB_DSN"])
	if err != nil || cfg.DBName == "" {
		return "", errors.New("panel database name not found in " + panelEnvFile)
	}
	return cfg.DBName, nil
}

// panelUpdateStatus returns the running version and the state of the last update.
func panelUpdateStatus(map[string]any) (map[string]any, error) {
	result := map[string]any{"version": selfupdate.Version, "mariadbUpgrading": mariadbUpgrading(), "preparing": updatePreparing.Load()}
	if st, ok := readUpdateStatus(); ok {
		result["status"] = st
	}
	return result, nil
}

// panelUpdate checks the signed manifest, stages the bundle, backs up the binaries and
// starts the helper that applies the update.
func panelUpdate(payload map[string]any) (map[string]any, error) {
	if isNode() { // no otonod and no panel database here (node_update.go)
		return nil, errors.New("this server is updated by its panel")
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
	if !selfupdate.Newer(m.Version, from) {
		return nil, fmt.Errorf("%s is not newer than the installed %s", m.Version, from)
	}
	if want := str(payload, "version"); want != "" && want != m.Version {
		return nil, fmt.Errorf("the update URL now offers %s, not %s; check again", m.Version, want)
	}

	if _, err := panelDBName(); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(updateRoot, 0700); err != nil {
		return nil, err
	}
	stage := filepath.Join(updateRoot, "stage-"+m.Version)
	_ = os.RemoveAll(stage)
	if err := os.MkdirAll(filepath.Join(stage, "bin"), 0700); err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			_ = os.RemoveAll(stage)
		}
	}()
	if err := stageBundle(ctx, base, m, stage); err != nil {
		return nil, err
	}
	packages, err := prepareRelease(payload, stage)
	if err != nil {
		return nil, err
	}

	// The binaries are saved now; the database is dumped by the helper after it stops
	// otonod, so the dump holds every change made before the update.
	backup := filepath.Join(updateRoot, "backup-"+time.Now().UTC().Format("20060102-150405"))
	if err := backupBinaries(backup); err != nil {
		_ = os.RemoveAll(backup)
		return nil, fmt.Errorf("backup before update: %w", err)
	}
	// The helper is this (known good) agent image, copied into /usr/local/bin so it runs
	// with the usual binary label and survives the agent being replaced. /proc/self/exe
	// is the running image even when the file on disk was replaced since.
	if err := copyBinary("/proc/self/exe", updateHelper); err != nil {
		_ = os.RemoveAll(backup)
		return nil, fmt.Errorf("update helper: %w", err)
	}
	st := updateStatus{State: "applying", From: from, To: m.Version, Backup: backup, Started: time.Now().UTC().Format(time.RFC3339), Message: "installing"}
	if err := writeUpdateStatus(st); err != nil {
		_ = os.RemoveAll(backup)
		return nil, err
	}
	unit := "otono-panel-update-" + time.Now().UTC().Format("20060102150405")
	if out, err := exec.Command("systemd-run", "--unit="+unit, "--collect", "--quiet", "--", updateHelper, "update-apply", stage, backup, from, m.Version).CombinedOutput(); err != nil {
		st.State, st.Message, st.Finished = "not_applied", "could not start the update: "+strings.TrimSpace(string(out)), time.Now().UTC().Format(time.RFC3339)
		_ = writeUpdateStatus(st)
		_ = os.RemoveAll(backup)
		return nil, errors.New(st.Message)
	}
	ok = true
	pruneUpdates(stage)
	return map[string]any{"from": from, "to": m.Version, "backup": backup, "unit": unit, "packages": packages}, nil
}

// stageBundle downloads the tarball, checks its hash and extracts exactly the
// manifest's files (regular files, top level, matching size and hash) into stage/bin.
func stageBundle(ctx context.Context, base string, m selfupdate.Manifest, stage string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/"+m.Tarball, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept-Encoding", "identity")
	resp, err := selfupdate.Client(7 * time.Minute).Do(req)
	if err != nil {
		return fmt.Errorf("download: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download: HTTP %d", resp.StatusCode)
	}
	bundle := filepath.Join(stage, "bundle.tar.gz")
	f, err := os.OpenFile(bundle, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	hash := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, hash), io.LimitReader(resp.Body, selfupdate.MaxTarball+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("download: %w", err)
	}
	if n > selfupdate.MaxTarball {
		return errors.New("bundle is too large")
	}
	var sum [32]byte
	copy(sum[:], hash.Sum(nil))
	if selfupdate.SHA256Hex(sum) != m.TarballSHA256 {
		return errors.New("bundle checksum does not match the signed manifest")
	}
	defer os.Remove(bundle)

	want := map[string]selfupdate.File{}
	for _, file := range m.Files {
		want[file.Name] = file
	}
	in, err := os.Open(bundle)
	if err != nil {
		return err
	}
	defer in.Close()
	gz, err := gzip.NewReader(in)
	if err != nil {
		return fmt.Errorf("bundle: %w", err)
	}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("bundle: %w", err)
		}
		name := path.Clean(strings.TrimPrefix(h.Name, "./"))
		if h.Typeflag == tar.TypeDir && name == "." {
			continue
		}
		file, expected := want[name]
		if !expected || h.Typeflag != tar.TypeReg || h.Size != file.Size {
			return fmt.Errorf("bundle holds an unexpected entry %q", h.Name)
		}
		delete(want, name)
		target := filepath.Join(stage, "bin", name)
		out, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0700)
		if err != nil {
			return err
		}
		fileHash := sha256.New()
		written, err := io.Copy(io.MultiWriter(out, fileHash), io.LimitReader(tr, file.Size))
		if cerr := out.Close(); err == nil {
			err = cerr
		}
		if err != nil || written != file.Size {
			return fmt.Errorf("bundle: %s is incomplete", name)
		}
		copy(sum[:], fileHash.Sum(nil))
		if selfupdate.SHA256Hex(sum) != file.SHA256 {
			return fmt.Errorf("%s checksum does not match the signed manifest", name)
		}
	}
	if len(want) > 0 {
		return errors.New("bundle is missing files listed in the manifest")
	}
	return nil
}

// backupBinaries copies the installed panel binaries to dir for a rollback.
func backupBinaries(dir string) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	for name := range selfupdate.Files {
		src := filepath.Join("/usr/local/bin", name)
		if _, err := os.Lstat(src); os.IsNotExist(err) {
			continue
		}
		if err := copyBinary(src, filepath.Join(dir, name)); err != nil {
			return err
		}
	}
	return nil
}

// dumpPanelDB writes the panel database to dir/panel.sql; otonod is stopped by then.
func dumpPanelDB(dir string) error {
	db, err := panelDBName()
	if err != nil {
		return err
	}
	out, err := os.OpenFile(filepath.Join(dir, "panel.sql"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute) // otonod is down meanwhile
	defer cancel()
	cmd := exec.CommandContext(ctx, "mariadb-dump", "--single-transaction", "--routines", "--events", "--add-drop-database", "--databases", db)
	cmd.Stdout = out
	var stderr strings.Builder
	cmd.Stderr = &stderr
	err = cmd.Run()
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("mysqldump: %v %s", err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

// dumpWebmailDB writes Roundcube's address books, identities and preferences to file, without
// the rows of its sessions and caches.
func dumpWebmailDB(file string) error {
	args := []string{"--single-transaction", "--result-file=" + file}
	for _, t := range []string{"session", "cache", "cache_index", "cache_messages", "cache_shared", "cache_thread"} {
		args = append(args, "--ignore-table-data=roundcube."+t)
	}
	if out, err := runFor(5*time.Minute, "mariadb-dump", append(args, "roundcube")...); err != nil {
		return fmt.Errorf("mariadb-dump: %s", lastLines(out, 2))
	}
	return nil
}

// copyBinary writes src to dst through a temporary file in dst's folder and a rename,
// so a running binary is never half written and the new file gets the folder's label.
func copyBinary(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := filepath.Join(filepath.Dir(dst), "."+filepath.Base(dst)+".new")
	_ = os.Remove(tmp)
	out, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0755)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	if err == nil {
		err = out.Sync()
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(tmp, 0755)
	}
	if err == nil {
		err = os.Rename(tmp, dst)
	}
	if err != nil {
		_ = os.Remove(tmp)
	}
	return err
}

// pruneUpdates keeps the three newest backups and only the current stage folder.
func pruneUpdates(keepStage string) {
	entries, err := os.ReadDir(updateRoot)
	if err != nil {
		return
	}
	backups := []string{}
	for _, entry := range entries {
		full := filepath.Join(updateRoot, entry.Name())
		switch {
		case strings.HasPrefix(entry.Name(), "backup-") && entry.IsDir():
			backups = append(backups, full)
		case strings.HasPrefix(entry.Name(), "stage-") && full != keepStage:
			_ = os.RemoveAll(full)
		}
	}
	sort.Strings(backups)
	for len(backups) > 3 {
		_ = os.RemoveAll(backups[0])
		backups = backups[1:]
	}
}

// panelHealthURL is otonod's health check on the address it listens on (loopback
// when it listens on every address).
func panelHealthURL() string {
	host, port := "127.0.0.1", "2087"
	if h, p, err := net.SplitHostPort(panelEnv()["OTONO_ADDR"]); err == nil {
		if p != "" {
			port = p
		}
		if ip := net.ParseIP(h); ip != nil && !ip.IsUnspecified() {
			host = h
		} else if h == "::" {
			host = "::1"
		}
	}
	scheme := "https"
	if panelEnv()["OTONO_TLS"] == "0" {
		scheme = "http"
	}
	return scheme + "://" + net.JoinHostPort(host, port) + "/api/health"
}

// panelHealthy waits until the agent and otonod both run version, three checks in a row
// with otonod active: one good answer can come from a process that then crashes.
func panelHealthy(version string, wait time.Duration) bool {
	// Loopback to our own panel, which is usually self-signed: the version check, not the
	// certificate, is what this proves.
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	deadline := time.Now().Add(wait)
	passes := 0
	for time.Now().Before(deadline) && passes < 3 {
		time.Sleep(3 * time.Second)
		passes++
		if agentVersion() != version {
			passes = 0
			continue
		} // a crash-looping agent can still be "active"
		if exec.Command("systemctl", "is-active", "--quiet", "otonod").Run() != nil {
			passes = 0
			continue
		}
		resp, err := client.Get(panelHealthURL())
		if err != nil {
			passes = 0
			continue
		}
		var body struct{ Status, Version string }
		_ = json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || body.Status != "ok" || body.Version != version {
			passes = 0
		}
	}
	return passes >= 3
}

// agentVersion asks the running agent over its socket ("" when it does not answer).
func agentVersion() string {
	socket := os.Getenv("OTONO_AGENT_SOCKET")
	if socket == "" {
		socket = "/run/otono/agent.sock"
	}
	conn, err := net.DialTimeout("unix", socket, 3*time.Second)
	if err != nil {
		return ""
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte(`{"op":"panel.update.status","payload":{}}` + "\n")); err != nil {
		return ""
	}
	line, err := bufio.NewReader(conn).ReadBytes('\n')
	if err != nil {
		return ""
	}
	var reply struct {
		OK     bool `json:"ok"`
		Result struct {
			Version string `json:"version"`
		} `json:"result"`
	}
	if json.Unmarshal(line, &reply) != nil || !reply.OK {
		return ""
	}
	return reply.Result.Version
}

// updateApply runs as "otono-agent update-apply STAGE BACKUP FROM TO" in its own unit.
func updateApply(stage, backup, from, to string) {
	log.SetFlags(log.LstdFlags | log.LUTC)
	st, _ := readUpdateStatus()
	st.From, st.To, st.Backup, st.State = from, to, backup, "applying"
	finish := func(state, message string) {
		st.State, st.Message, st.Finished = state, message, time.Now().UTC().Format(time.RFC3339)
		if err := writeUpdateStatus(st); err != nil {
			log.Printf("update status: %v", err)
		}
		log.Printf("panel update %s -> %s: %s: %s", from, to, state, message)
	}
	time.Sleep(10 * time.Second) // let the worker record the job before otonod stops

	// Stop otonod, then dump: the dump holds everything up to the update.
	err := exec.Command("systemctl", "stop", "otonod").Run()
	if err != nil {
		err = fmt.Errorf("stop otonod: %w", err)
	}
	var entries []os.DirEntry
	if err == nil {
		entries, err = os.ReadDir(filepath.Join(stage, "bin"))
	}
	if err == nil {
		err = dumpPanelDB(backup)
	}
	if err != nil {
		note := from + " keeps running"
		if startErr := exec.Command("systemctl", "start", "otonod").Run(); startErr != nil {
			note = "starting " + from + " again failed: " + startErr.Error()
		}
		finish("not_applied", "not updated, "+note+": "+err.Error())
		return
	}
	undoFiles, installErr := installReleaseFiles(filepath.Join(stage, "system", "files"), backup, "", reloadSystemFiles)
	newStarted := false // the new otonod may have changed the database
	for _, entry := range entries {
		if installErr != nil {
			break
		}
		if !selfupdate.Files[entry.Name()] {
			continue
		}
		if installErr = copyBinary(filepath.Join(stage, "bin", entry.Name()), filepath.Join("/usr/local/bin", entry.Name())); installErr != nil {
			break
		}
	}
	if installErr == nil {
		// `otono api` is otonod under another name (cmd/otonod/cli.go); servers installed
		// before it existed get the link here.
		if _, err := os.Lstat("/usr/local/bin/otono"); os.IsNotExist(err) {
			_ = os.Symlink("otonod", "/usr/local/bin/otono")
		}
		_ = exec.Command("systemctl", "restart", "otono-agent").Run()
		_ = exec.Command("systemctl", "start", "otonod").Run()
		newStarted = true
		if panelHealthy(to, 2*time.Minute) {
			_ = os.RemoveAll(stage)
			finish("ok", "updated to "+to)
			return
		}
		installErr = errors.New("the panel did not report " + to + " as healthy within two minutes")
	}

	// Roll back: old binaries, the database as it was before the update, restart.
	_ = exec.Command("systemctl", "stop", "otonod").Run()
	for name := range selfupdate.Files {
		dst := filepath.Join("/usr/local/bin", name)
		if _, err := os.Stat(filepath.Join(backup, name)); err == nil {
			if err := copyBinary(filepath.Join(backup, name), dst); err != nil {
				log.Printf("restore %s: %v", name, err)
			}
		} else {
			_ = os.Remove(dst) // added by the update
		}
	}
	undoFiles()
	dbNote := ""
	if !newStarted {
		dbNote = "; the database was not touched"
	} else if dump, err := os.Open(filepath.Join(backup, "panel.sql")); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
		cmd := exec.CommandContext(ctx, "mariadb")
		cmd.Stdin = dump
		out, err := cmd.CombinedOutput()
		cancel()
		_ = dump.Close()
		if err != nil {
			// The dump starts with DROP DATABASE: a half restore must not be served (otonod
			// would recreate an empty schema and report healthy), not even after a reboot.
			_ = exec.Command("systemctl", "disable", "otonod").Run()
			_ = exec.Command("systemctl", "restart", "otono-agent").Run()
			finish("failed", installErr.Error()+"; the database restore failed, otonod is stopped and disabled; restore by hand from "+backup+", then systemctl enable --now otonod: "+lastLines(string(out), 3))
			return
		}
	} else {
		_ = exec.Command("systemctl", "disable", "otonod").Run()
		_ = exec.Command("systemctl", "restart", "otono-agent").Run()
		finish("failed", installErr.Error()+"; the database dump is missing, otonod is stopped and disabled; restore by hand from "+backup+", then systemctl enable --now otonod")
		return
	}
	_ = exec.Command("systemctl", "restart", "otono-agent").Run()
	_ = exec.Command("systemctl", "start", "otonod").Run()
	if panelHealthy(from, 2*time.Minute) {
		state := "rolled_back"
		if !newStarted {
			state = "not_applied"
		} // nothing new ran: retried like a failed download
		finish(state, installErr.Error()+"; restored "+from+dbNote)
		return
	}
	finish("failed", installErr.Error()+"; the rollback to "+from+" is not healthy either; restore by hand from "+backup+dbNote)
}

// ---- Panel backup: the panel database and /etc/otono, daily -------------------------
// Account backups do not hold the panel itself. Without this, a lost panel database
// (accounts, sites, DNS records, users, 2FA) or a lost /etc/otono (v3.env, the TOTP key,
// node TLS, SSL keys) could only be rebuilt by hand. Restore is manual (docs/BACKUPS.md).

const (
	panelBackupDir  = "/var/backups/otono/panel"
	panelBackupKeep = 14
)

var panelBackupMu sync.Mutex

// panelBackupNow is the op panel.backup: one dated folder with panel.sql and config.tar.gz.
func panelBackupNow(payload map[string]any) (map[string]any, error) {
	if !panelBackupMu.TryLock() {
		return nil, errors.New("a panel backup is running")
	}
	defer panelBackupMu.Unlock()
	// One asked-for copy an hour at most: the newest 14 are kept, and a row of clicks
	// would otherwise push the daily copies out.
	if manual, _ := payload["manual"].(bool); manual {
		if entries, err := os.ReadDir(panelBackupDir); err == nil && len(entries) > 0 {
			newest := entries[len(entries)-1].Name()
			if t, err := time.Parse("20060102T150405Z", newest); err == nil && time.Since(t) < time.Hour {
				return nil, errors.New("the newest panel backup is less than an hour old")
			}
		}
	}
	if _, err := os.Stat(panelEnvFile); err != nil {
		return nil, errors.New("this node has no panel to back up")
	}
	if err := os.MkdirAll(panelBackupDir, 0700); err != nil {
		return nil, err
	}
	_ = os.Chmod(panelBackupDir, 0700) // the copies hold v3.env (database password) and the TOTP key
	stamp := time.Now().UTC().Format("20060102T150405Z")
	dir := filepath.Join(panelBackupDir, stamp)
	if err := os.Mkdir(dir, 0700); err != nil {
		return nil, err
	}
	fail := func(err error) (map[string]any, error) {
		_ = os.RemoveAll(dir)
		return nil, err
	}
	if err := dumpPanelDB(dir); err != nil {
		return fail(err)
	}
	// /etc/otono is root's (0750 root:otono): no tenant can place a link in it.
	// The DKIM private keys too: with new keys every customer would have to change DNS.
	// Not the recovery key: a copy sent after "Stop encrypting" would open every copy sealed before it.
	// Nor the signing key: who has a copy could change it and sign it again.
	args := []string{"--exclude=etc/otono/panel-backup.key", "--exclude=etc/otono/panel-sign.key", "-czf", filepath.Join(dir, "config.tar.gz"), "-C", "/", "etc/otono"}
	if fileExists("/etc/opendkim/keys") {
		args = append(args, "etc/opendkim/keys")
	}
	// What else no account backup has: certbot's renewal of the hostname certificate, and the
	// calendars and contacts of the mailboxes. panel-restore.sh puts them back.
	for _, p := range []string{"etc/letsencrypt", "var/lib/radicale/collections"} {
		if fileExists("/" + p) {
			args = append(args, p)
		}
	}
	webmail := ""
	if fileExists("/var/lib/mysql/roundcube") {
		webmail = "saved"
		// A broken webmail database must not stop the copy of the panel itself.
		if err := dumpWebmailDB(filepath.Join(dir, "webmail.sql")); err != nil {
			webmail = err.Error()
			log.Printf("panel backup: webmail database: %v", err)
		} else {
			args = append(args, "-C", dir, "webmail.sql")
		}
	}
	// Exit code 1 is only "file changed as we read it": a calendar saved meanwhile.
	tarCmd := exec.Command("tar", args...)
	if out, err := tarCmd.CombinedOutput(); err != nil && tarCmd.ProcessState.ExitCode() != 1 {
		return fail(fmt.Errorf("config: %s", lastLines(strings.TrimSpace(string(out)), 2)))
	}
	_ = os.Remove(filepath.Join(dir, "webmail.sql")) // it is in config.tar.gz
	manifest, _ := json.MarshalIndent(map[string]any{"format": "otono-panel-backup", "webmail": webmail, "version": selfupdate.Version, "created": stamp, "files": []string{"panel.sql", "config.tar.gz"}}, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), manifest, 0600); err != nil {
		return fail(err)
	}
	removed := panelBackupPrune()
	list, _ := panelBackupList(nil)
	list["created"], list["removed"] = stamp, removed
	return list, nil
}

// panelBackupPrune keeps the newest panelBackupKeep folders and returns how many it removed.
func panelBackupPrune() int {
	entries, err := os.ReadDir(panelBackupDir)
	if err != nil {
		return 0
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() || !panelBackupNameRE.MatchString(e.Name()) {
			continue
		}
		// A folder without manifest.json is a crashed run: it goes, and never counts toward
		// the copies kept. Only panelBackupNow calls this, holding panelBackupMu, so no
		// backup is being written meanwhile.
		if _, err := os.Stat(filepath.Join(panelBackupDir, e.Name(), "manifest.json")); err != nil {
			_ = os.RemoveAll(filepath.Join(panelBackupDir, e.Name()))
			continue
		}
		names = append(names, e.Name())
	}
	sort.Strings(names) // the stamp sorts by time
	removed := 0
	for len(names) > panelBackupKeep {
		if os.RemoveAll(filepath.Join(panelBackupDir, names[0])) == nil {
			removed++
		}
		names = names[1:]
	}
	return removed
}

var panelBackupNameRE = regexp.MustCompile(`^\d{8}T\d{6}Z$`)

// panelBackupPack is the op panel.backup.pack: the complete copy <name> as one file,
// <folder>/otono-panel-<name>.tar (panel.sql, config.tar.gz, manifest.json), for upload to
// the backup destinations, encrypted when there is a recovery key (backup_seal.go). Made once; the
// folder's pruning removes it with the copy.
func panelBackupPack(payload map[string]any) (map[string]any, error) {
	name := str(payload, "name")
	if !panelBackupNameRE.MatchString(name) {
		return nil, errors.New("invalid panel backup name")
	}
	panelBackupMu.Lock() // not while a copy is written or pruned
	defer panelBackupMu.Unlock()
	dir := filepath.Join(panelBackupDir, name)
	if _, err := os.Stat(filepath.Join(dir, "manifest.json")); err != nil {
		return nil, errors.New("panel backup not found or not complete")
	}
	file := filepath.Join(dir, "otono-panel-"+name+".tar")
	path, err := sealPanelCopy(file, func() error {
		tmp := file + ".part"
		if out, err := exec.Command("tar", "-cf", tmp, "-C", dir, "panel.sql", "config.tar.gz", "manifest.json").CombinedOutput(); err != nil {
			_ = os.Remove(tmp)
			return fmt.Errorf("pack: %s", lastLines(strings.TrimSpace(string(out)), 2))
		}
		_ = os.Chmod(tmp, 0600) // it holds the database password and the 2FA key
		return os.Rename(tmp, file)
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"path": path}, nil
}

// panelBackupList is the op panel.backups: the folders, newest first, with their size.
func panelBackupList(map[string]any) (map[string]any, error) {
	items := []map[string]any{}
	entries, _ := os.ReadDir(panelBackupDir)
	for i := len(entries) - 1; i >= 0; i-- {
		e := entries[i]
		if !e.IsDir() || !panelBackupNameRE.MatchString(e.Name()) {
			continue
		}
		var size int64
		complete := true
		for _, f := range []string{"panel.sql", "config.tar.gz", "manifest.json"} {
			info, err := os.Stat(filepath.Join(panelBackupDir, e.Name(), f))
			if err != nil {
				complete = false
				continue
			}
			size += info.Size()
		}
		at, _ := time.Parse("20060102T150405Z", e.Name())
		items = append(items, map[string]any{"name": e.Name(), "path": filepath.Join(panelBackupDir, e.Name()), "created": at.Format(time.RFC3339), "sizeBytes": size, "complete": complete})
	}
	return map[string]any{"items": items, "keep": panelBackupKeep, "folder": panelBackupDir}, nil
}

// panelBackupSchedule runs panel.backup when the newest copy is a day old (checked hourly).
func panelBackupSchedule() {
	if _, err := os.Stat(panelEnvFile); err != nil {
		return // a remote node: the panel lives on the control node
	}
	for {
		newest := time.Time{}
		if entries, err := os.ReadDir(panelBackupDir); err == nil {
			for _, e := range entries {
				if at, err := time.Parse("20060102T150405Z", e.Name()); err == nil && at.After(newest) {
					if _, err := os.Stat(filepath.Join(panelBackupDir, e.Name(), "manifest.json")); err == nil {
						newest = at
					}
				}
			}
		}
		// Not while scheduled backups are held: a restore of that copy would leave them off for good.
		if time.Since(newest) >= 24*time.Hour && !fileExists(panelRestoreHold) {
			if _, err := panelBackupNow(nil); err != nil {
				log.Printf("panel backup: %v", err)
			}
		}
		time.Sleep(time.Hour)
	}
}
