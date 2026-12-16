package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"otonopanel/v3/internal/phprt"
)

// Excimer built from its PECL source, for the PHP builds that have no package of it: the
// OS PHP (AppStream) and LiteSpeed's lsphp (docs/MONITOR.md). Remi's PHP versions use
// Remi's package instead (phptraceInstall). The owner approved this build: it adds the
// runtime's -devel package (phpize) and downloads one pinned tarball, checked against its
// SHA-256 before anything in it runs.
const (
	excimerVersion = "1.2.6"
	excimerSHA256  = "7b5fe1f68f2b1a62bd0394d4bf165eafe6b7ceb3fc20ab885e733d356db0d034"
	excimerURL     = "https://pecl.php.net/get/excimer-" + excimerVersion + ".tgz"
	excimerINI     = "40-otono-excimer.ini"
)

// excimerFromSource reports whether a runtime gets Excimer from this build.
func excimerFromSource(rt phprt.Runtime) bool {
	return rt.Handler == phprt.LSPHP || rt.PkgPrefix == "php-"
}

// excimerDevel is the -devel package and the bin folder of phpize and php-config.
func excimerDevel(rt phprt.Runtime) (pkg, bin string) {
	if rt.Handler == phprt.LSPHP {
		return rt.PkgPrefix + "devel", filepath.Dir(rt.CLI)
	}
	return "php-devel", "/usr/bin"
}

// excimerBuild downloads, checks, builds and installs Excimer for one runtime, then
// loads it with an ini file in the runtime's php.d. The caller restarts the PHP
// processes. The build runs in a fresh root-only folder that is removed afterwards.
func excimerBuild(rt phprt.Runtime) error {
	pkg, bin := excimerDevel(rt)
	if out, err := runFor(10*time.Minute, "dnf", "-y", "-q", "install", pkg); err != nil {
		return fmt.Errorf("dnf install %s: %s", pkg, lastLines(out, 3))
	}
	phpize, phpConfig := filepath.Join(bin, "phpize"), filepath.Join(bin, "php-config")
	if !fileExists(phpize) || !fileExists(phpConfig) {
		return fmt.Errorf("%s did not install phpize and php-config in %s", pkg, bin)
	}
	work, err := os.MkdirTemp("/root", "otono-excimer-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	tgz := filepath.Join(work, "excimer.tgz")
	if err := excimerDownload(tgz); err != nil {
		return err
	}
	if out, err := runFor(time.Minute, "tar", "-xzf", tgz, "-C", work, "--no-same-owner", "--no-same-permissions"); err != nil {
		return fmt.Errorf("unpack: %s", lastLines(out, 2))
	}
	src := filepath.Join(work, "excimer-"+excimerVersion)
	for _, step := range [][]string{{phpize}, {"./configure", "--with-php-config=" + phpConfig}, {"make", "-j2"}} {
		cmd := exec.Command(step[0], step[1:]...)
		cmd.Dir = src
		if out, err := runCmdFor(cmd, 10*time.Minute); err != nil {
			return fmt.Errorf("%s: %s", filepath.Base(step[0]), lastLines(out, 3))
		}
	}
	extDir, err := runFor(20*time.Second, phpConfig, "--extension-dir")
	extDir = strings.TrimSpace(extDir)
	if err != nil || !filepath.IsAbs(extDir) || !fileExists(extDir) {
		return fmt.Errorf("php-config --extension-dir: %q", extDir)
	}
	built, err := os.ReadFile(filepath.Join(src, "modules", "excimer.so"))
	if err != nil {
		return err
	}
	so := filepath.Join(extDir, "excimer.so")
	if err := writeFileAtomic(so, built, 0755); err != nil {
		return err
	}
	_ = exec.Command("restorecon", so).Run() // lib_t like the other extensions: httpd_t maps it
	ini := "; Otono Panel: Excimer " + excimerVersion + " built from PECL for the PHP tracer (docs/MONITOR.md)\nextension=excimer.so\n"
	if err := writeFileAtomic(filepath.Join(rt.INIDir, excimerINI), []byte(ini), 0644); err != nil {
		return err
	}
	out, err := runFor(20*time.Second, rt.CLI, "-r", `echo extension_loaded("excimer") ? "yes" : "no";`)
	if err != nil || strings.TrimSpace(out) != "yes" {
		_ = os.Remove(filepath.Join(rt.INIDir, excimerINI))
		return fmt.Errorf("Excimer was built but PHP %s does not load it: %s", rt.Version, lastLines(out, 2))
	}
	return nil
}

// excimerDownload fetches the pinned tarball (at most 5 MB) and checks its SHA-256.
func excimerDownload(path string) error {
	client := &http.Client{Timeout: 2 * time.Minute}
	resp, err := client.Get(excimerURL)
	if err != nil {
		return fmt.Errorf("download Excimer: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download Excimer: HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 5<<20))
	if err != nil {
		return err
	}
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != excimerSHA256 {
		return errors.New("the Excimer download does not match its pinned checksum: nothing was built")
	}
	return os.WriteFile(path, raw, 0600)
}
