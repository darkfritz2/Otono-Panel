package main

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestInstallReleaseFiles(t *testing.T) {
	dir := t.TempDir()
	staged, backup, root := filepath.Join(dir, "files"), filepath.Join(dir, "backup"), filepath.Join(dir, "root")
	write := func(path, text string, mode os.FileMode) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), mode); err != nil {
			t.Fatal(err)
		}
	}
	read := func(path string) string { raw, _ := os.ReadFile(path); return string(raw) }
	units := "/etc/systemd/system/"
	_ = os.MkdirAll(backup, 0700)
	write(filepath.Join(staged, units, "otonod.service"), "new", 0600)
	write(filepath.Join(staged, units, "otono-agent.service"), "same", 0600)
	write(filepath.Join(staged, units, "otono-extra.timer"), "added", 0600)
	write(filepath.Join(staged, units, "otono-masked.service"), "new", 0600)
	write(filepath.Join(root, units, "otonod.service"), "old", 0600)
	write(filepath.Join(root, units, "otono-agent.service"), "same", 0644)
	if err := os.Symlink("/dev/null", filepath.Join(root, units, "otono-masked.service")); err != nil {
		t.Fatal(err)
	}
	reloads := 0
	undo, err := installReleaseFiles(staged, backup, root, func() { reloads++ })
	if err != nil {
		t.Fatal(err)
	}
	if read(filepath.Join(root, units, "otonod.service")) != "new" || read(filepath.Join(root, units, "otono-extra.timer")) != "added" || reloads != 1 {
		t.Error("the new files are not in place")
	}
	if read(filepath.Join(backup, "otonod.service")) != "old" {
		t.Error("no copy of the old file")
	}
	if to, _ := os.Readlink(filepath.Join(root, units, "otono-masked.service")); to != "/dev/null" {
		t.Error("a masked service was replaced")
	}
	undo()
	info, _ := os.Stat(filepath.Join(root, units, "otonod.service"))
	if read(filepath.Join(root, units, "otonod.service")) != "old" || info.Mode().Perm() != 0600 || fileExists(filepath.Join(root, units, "otono-extra.timer")) || reloads != 2 {
		t.Error("the old files are not back")
	}

	// Nothing to change: systemd is left alone.
	same := filepath.Join(dir, "same")
	write(filepath.Join(same, units, "otono-agent.service"), "same", 0600)
	if undo, err = installReleaseFiles(same, backup, root, func() { reloads++ }); err != nil || reloads != 2 {
		t.Errorf("unchanged files: %v, %d reloads", err, reloads)
	}
	undo()
	if reloads != 2 {
		t.Error("undoing nothing reloaded systemd")
	}

	// Outside the panel's own files: refused, and what was written before it can be undone.
	for i, bad := range []string{"/etc/passwd", units + "sshd.service", "/etc/tmpfiles.d/other.conf", units + "otonod.service.d/x.conf"} {
		tree := filepath.Join(dir, "bad", string(rune('a'+i)))
		write(filepath.Join(tree, bad), "x", 0600)
		undo, err := installReleaseFiles(tree, backup, root, func() {})
		if err == nil || fileExists(filepath.Join(root, bad)) {
			t.Errorf("%s was accepted", bad)
		}
		undo()
	}
}

func TestReleasePackages(t *testing.T) {
	// firewalld is on both lists: a server without it stays without it.
	if got := newPackages([]string{"httpd", "firewalld"}, []string{"httpd", "firewalld", "nfs-utils", "nfs-utils"}); !slices.Equal(got, []string{"nfs-utils"}) {
		t.Errorf("new packages: %v", got)
	}
	for _, bad := range []string{"", "httpd --allowerasing", "a;b", "$(x)"} {
		if _, err := packageNames(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	names, err := ownPackages()
	if err != nil || !slices.Contains(names, "curl") || !slices.Contains(names, "openssl") {
		t.Errorf("the list of install.sh: %v %v", names, err)
	}
	// What a server for the panel only gets when it takes accounts (serverHosting).
	if names, err := hostingPackages(); err != nil || !slices.Equal(names, []string{"dovecot", "dovecot-pigeonhole", "bind", "pure-ftpd"}) {
		t.Errorf("the packages for accounts: %v %v", names, err)
	}

	updatePreparing.Store(true)
	if mariadbUpgradeBusy() == nil {
		t.Error("a MariaDB upgrade may start while an update installs packages")
	}
	updatePreparing.Store(false)
	mariadbUpgradeMu.Lock()
	if _, err := beginUpdate(); err == nil || updatePreparing.Load() {
		t.Error("an update may start while a MariaDB upgrade is prepared")
	}
	mariadbUpgradeMu.Unlock()

	dir := t.TempDir()
	if err := writeReleaseFiles(dir); err != nil {
		t.Fatal(err)
	}
	// What this agent writes out is what an agent accepts.
	undo, err := installReleaseFiles(filepath.Join(dir, "files"), t.TempDir(), t.TempDir(), func() {})
	if err != nil {
		t.Error(err)
	}
	undo()
	if fileExists(filepath.Join(dir, "files/etc/systemd/system/otonod.service")) == isNode() {
		t.Error("the panel's service file belongs on the panel's server only")
	}
}

// TestLivePrepareRelease runs the step before an update with a built agent on a server:
// OTONO_TEST_NEXT_AGENT names it. It lists the same packages, so nothing is installed.
func TestLivePrepareRelease(t *testing.T) {
	agent := os.Getenv("OTONO_TEST_NEXT_AGENT")
	if agent == "" {
		t.Skip("OTONO_TEST_NEXT_AGENT is not set")
	}
	stage := t.TempDir()
	if err := os.MkdirAll(filepath.Join(stage, "bin"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := copyBinary(agent, filepath.Join(stage, "bin", "otono-agent")); err != nil {
		t.Fatal(err)
	}
	added, err := prepareRelease(map[string]any{}, stage)
	if err != nil || len(added) != 0 {
		t.Fatalf("prepare: %v %v", added, err)
	}
	if fileExists(nextAgent) {
		t.Error("the new agent was left in the programs' folder")
	}
	// The files of this version are the ones this server has.
	reloads := 0
	undo, err := installReleaseFiles(filepath.Join(stage, "system", "files"), t.TempDir(), "", func() { reloads++ })
	defer undo()
	if err != nil || reloads != 0 {
		t.Errorf("the service files: %v, %d reloads", err, reloads)
	}
}
