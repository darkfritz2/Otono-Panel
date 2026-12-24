package main

// Which CSF release is installed: always the newest one the project published, checked by the
// project's own signature instead of a fixed version and checksum. See docs/FIREWALL_2FA.md.

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	csfReleases = "https://api.github.com/repos/Aetherinox/csf-firewall/releases?per_page=30"
	csfDownload = "https://github.com/Aetherinox/csf-firewall/releases/download/%s/%s"
	// The project's release key (github.com/Aetherinox.gpg, "Binary Ninja"); it signed every
	// release checked from 15.10 to 16.03. A file is used only when this key signed its checksum,
	// whoever serves it.
	csfKeyFingerprint = "E8BA8C94B33416730D8C05C257697A1CBA63B9FE"
	csfVersionFile    = "/etc/csf/version.txt"
	// Not csf-before-update.tar: older agents left that one behind after an update that was undone,
	// and csfRecover would put such an old firewall back.
	csfUndoFile = "/var/lib/otono/csf-undo.tar"
)

//go:embed csf-release-key.gpg
var csfReleaseKey []byte

var csfVersionRE = regexp.MustCompile(`^(\d{1,3})\.(\d{1,3})$`)

// csfNewest is what the project published last, asked at most every 12 hours by the page.
var csfNewest struct {
	sync.Mutex
	version, err string
	at           time.Time
	asking       bool
}

// csfInstalledVersion is empty when CSF is not installed.
func csfInstalledVersion() string {
	raw, _ := os.ReadFile(csfVersionFile)
	if v := strings.TrimSpace(string(raw)); csfVersionRE.MatchString(v) && fileExists(csfBin) {
		return v
	}
	return ""
}

// csfNewer compares two versions; anything is newer than a text that is no version.
func csfNewer(a, b string) bool {
	x, y := csfVersionRE.FindStringSubmatch(a), csfVersionRE.FindStringSubmatch(b)
	if x == nil || y == nil {
		return x != nil
	}
	if x[1] != y[1] {
		return atoiOr(x[1]) > atoiOr(y[1])
	}
	return atoiOr(x[2]) > atoiOr(y[2])
}

// csfPick is the newest finished release.
func csfPick(releases []crsRelease) string {
	newest := ""
	for _, r := range releases {
		if v := strings.TrimPrefix(r.Tag, "v"); !r.Draft && !r.Prerelease && csfVersionRE.MatchString(v) && csfNewer(v, newest) {
			newest = v
		}
	}
	return newest
}

// csfLatest asks the project for its newest version and remembers the answer for the page.
func csfLatest() (string, error) {
	version, err := func() (string, error) {
		raw, err := crsGet(csfReleases, 8<<20)
		if err != nil {
			return "", err
		}
		var releases []crsRelease
		if err := json.Unmarshal(raw, &releases); err != nil {
			return "", fmt.Errorf("release list: %w", err)
		}
		if v := csfPick(releases); v != "" {
			return v, nil
		}
		return "", errors.New("the release list names no usable version")
	}()
	csfNewest.Lock()
	defer csfNewest.Unlock()
	csfNewest.at, csfNewest.err = time.Now(), ""
	if err != nil {
		csfNewest.err = err.Error()
		return "", err
	}
	csfNewest.version = version
	return version, nil
}

// csfLatestSeen is the remembered answer; an old one is asked again in the background, so the
// page never waits for GitHub.
func csfLatestSeen() (version, failed string) {
	csfNewest.Lock()
	defer csfNewest.Unlock()
	if !csfNewest.asking && time.Since(csfNewest.at) > 12*time.Hour {
		csfNewest.asking = true
		go func() {
			_, _ = csfLatest()
			csfNewest.Lock()
			csfNewest.asking = false
			csfNewest.Unlock()
		}()
	}
	return csfNewest.version, csfNewest.err
}

// csfSignedSums returns the text of a clear-signed checksum file, only when the project's key
// signed it. The text comes from gpgv, not from the file: lines outside the signed part do not count.
func csfSignedSums(signed []byte) (string, error) {
	dir, err := os.MkdirTemp("", "otono-csf-key-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)
	for name, content := range map[string][]byte{"key": csfReleaseKey, "sums": signed} {
		if err := os.WriteFile(filepath.Join(dir, name), content, 0600); err != nil {
			return "", err
		}
	}
	out, err := runFor(time.Minute, "gpgv", "--homedir", dir, "--status-fd", "1", "--keyring", dir+"/key", "--output", dir+"/text", dir+"/sums")
	if err == nil {
		for _, line := range strings.Split(out, "\n") {
			f := strings.Fields(line)
			if len(f) > 3 && f[0] == "[GNUPG:]" && f[1] == "VALIDSIG" && f[len(f)-1] == csfKeyFingerprint {
				text, err := os.ReadFile(dir + "/text")
				return string(text), err
			}
		}
	}
	return "", errors.New("the signature of the CSF release is not valid; it was not installed")
}

// csfSumOf returns the signed SHA-256 of the release file name. The version is in that name, so an
// older release under a new tag is refused.
func csfSumOf(signed []byte, name string) (string, error) {
	sums, err := csfSignedSums(signed)
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(sums, "\n") {
		if f := strings.Fields(line); len(f) == 2 && strings.TrimPrefix(f[1], "*") == name {
			return f[0], nil
		}
	}
	return "", fmt.Errorf("the signed checksums do not name %s", name)
}

// csfFetch puts the checked archive of version into csfWorkDir and unpacks it there.
func csfFetch(version string) (string, error) {
	name := "csf-firewall-v" + version + ".tgz"
	signed, err := crsGet(fmt.Sprintf(csfDownload, version, "sha256sum.txt.asc"), 64<<10)
	if err != nil {
		return "", err
	}
	want, err := csfSumOf(signed, name)
	if err != nil {
		return "", err
	}
	archive, err := crsGet(fmt.Sprintf(csfDownload, version, name), 64<<20)
	if err != nil {
		return "", err
	}
	if csfHash(archive) != want {
		return "", errors.New("the CSF download does not match its signed SHA-256; not installed")
	}
	_ = os.RemoveAll(csfWorkDir)
	if err := os.MkdirAll(csfWorkDir, 0700); err != nil {
		return "", err
	}
	file := filepath.Join(csfWorkDir, "csf.tgz")
	if err := os.WriteFile(file, archive, 0600); err != nil {
		return "", err
	}
	if out, err := runFor(2*time.Minute, "tar", "-xzf", file, "-C", csfWorkDir, "--no-same-owner"); err != nil {
		return "", fmt.Errorf("unpack: %s", lastLines(out, 2))
	}
	dir := filepath.Join(csfWorkDir, "csf")
	if raw, _ := os.ReadFile(dir + "/version.txt"); strings.TrimSpace(string(raw)) != version {
		return "", errors.New("the CSF archive is not version " + version)
	}
	return dir, nil
}

// csfRunInstaller tests the server and runs the release's own installer, for a first install and
// for an update (it keeps the settings and lists that are there).
func csfRunInstaller(dir string) error {
	// A deadline, or a hanging script would block every later firewall change.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	test := exec.CommandContext(ctx, "perl", "csftest.pl")
	test.Dir = dir
	result, _ := test.CombinedOutput()
	if !strings.Contains(string(result), "RESULT: csf should function on this server") {
		return fmt.Errorf("CSF test failed: %s", lastLines(string(result), 3))
	}
	install := exec.CommandContext(ctx, "sh", "install.sh")
	install.Dir = dir
	install.WaitDelay = 10 * time.Second
	if out, err := install.CombinedOutput(); err != nil {
		return fmt.Errorf("CSF install: %v %s", err, lastLines(string(out), 3))
	}
	csfLabelFiles()
	return nil
}

// csfLabelFiles: the installer copies its files with the label of the folder they were unpacked in.
// crond refuses a cron file with that one, and mandb logs a denial for the manual page each night.
func csfLabelFiles() {
	for _, file := range []string{"/etc/cron.d/csf-cron", "/etc/cron.d/lfd-cron", "/usr/local/man/man1/csf.1"} {
		if fileExists(file) {
			_, _ = runFor(time.Minute, "restorecon", file)
		}
	}
}

// csfUpdate installs the newest release over the one that is there. When CSF is the firewall and
// the new one loads no rules, the old one comes back.
func csfUpdate() ([]string, error) {
	have := csfInstalledVersion()
	if have == "" {
		return nil, errors.New("CSF is not installed")
	}
	if firewallMode() == "csf-pending" {
		return nil, errors.New("confirm the switch to CSF first, or go back to firewalld")
	}
	version, err := csfLatest()
	if err != nil {
		return nil, err
	}
	if !csfNewer(version, have) {
		return []string{"CSF " + have + " is the newest version"}, nil
	}
	dir, err := csfFetch(version)
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(csfWorkDir)
	return csfReplace(dir, have, version)
}

// csfReplace runs the unpacked release in dir over version have, and undoes it when that fails.
func csfReplace(dir, have, version string) ([]string, error) {
	active := csfActive()
	_ = os.Remove(csfUndoFile)
	save := []string{"--selinux", "--xattrs", "-cpf", csfUndoFile + ".new", "-C", "/", "etc/csf", "usr/local/csf", "usr/sbin/csf", "usr/sbin/lfd"}
	for _, unit := range []string{"usr/lib/systemd/system/csf.service", "usr/lib/systemd/system/lfd.service"} {
		if fileExists("/" + unit) {
			save = append(save, unit)
		}
	}
	if out, err := runFor(5*time.Minute, "tar", save...); err != nil {
		return nil, fmt.Errorf("save the installed CSF: %s", lastLines(out, 2))
	}
	// Under its name only when it is whole: csfRecover puts back what it finds there.
	if err := renameSynced(csfUndoFile+".new", csfUndoFile); err != nil {
		return nil, err
	}
	err := csfRunInstaller(dir)
	if err == nil {
		err = csfSetValues(map[string]string{"AUTO_UPDATES": "0"}) // the panel updates it, with this check
	}
	if err == nil && active {
		err = csfReload()
	}
	if err == nil {
		if !active {
			if err := csfStandDown(); err != nil {
				return nil, err
			}
		}
		_ = os.Remove(csfUndoFile)
		return []string{"CSF updated from " + have + " to " + version}, nil
	}
	if e := csfPutBack(); e != nil {
		return nil, fmt.Errorf("the update failed (%v) and %s could not be put back: %w", err, have, e)
	}
	return nil, fmt.Errorf("version %s did not work, %s is back: %w", version, have, err)
}

// csfPutBack undoes an update from the saved files and loads the rules again.
func csfPutBack() error {
	if out, err := runFor(5*time.Minute, "tar", "--selinux", "--xattrs", "-xpf", csfUndoFile, "-C", "/"); err != nil {
		return errors.New(lastLines(out, 2))
	}
	_ = os.Remove(csfUndoFile)
	_, _ = runFor(time.Minute, "systemctl", "daemon-reload")
	if csfActive() {
		return csfReload()
	}
	return csfStandDown()
}

// csfStandDown: CSF's installer stops and masks firewalld and turns CSF on. firewalld comes
// straight back, and CSF stays off until the administrator switches.
func csfStandDown() error {
	_, _ = runFor(time.Minute, "systemctl", "disable", "--now", "lfd", "csf")
	_, _ = runFor(time.Minute, "systemctl", "unmask", "firewalld")
	if out, err := runFor(2*time.Minute, "systemctl", "enable", "--now", "firewalld"); err != nil {
		return fmt.Errorf("firewalld did not come back after the CSF install: %s", lastLines(out, 2))
	}
	return nil
}

// csfReload loads the rules and restarts lfd, then looks whether the rules are there.
func csfReload() error {
	// After an error csf drops all rules and refuses "-ra" until this file is gone: the good
	// settings could not be loaded again.
	_ = os.Remove("/etc/csf/csf.error")
	out, err := runFor(5*time.Minute, csfBin, "-ra")
	if err != nil {
		return fmt.Errorf("csf -ra: %s", lastLines(out, 2))
	}
	if !csfRulesLoaded() {
		return errors.New("the CSF rules are not loaded, or SSH or the panel is missing in them: " + lastLines(out, 2))
	}
	return nil
}
