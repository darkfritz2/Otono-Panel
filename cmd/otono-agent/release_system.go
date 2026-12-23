package main

// What a release changes on the server besides its programs: packages it needs for the first time
// and the panel's own service files (docs/UPDATES.md). Both travel inside the new agent, so the
// bundle and its signature stay as they are. The running agent does the work: it lets the new one
// write out what it carries (release-files), and compares.

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"otonopanel/v3/deploy"
)

const nextAgent = "/usr/local/bin/otono-agent-next"

var (
	releasePackageRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,99}$`)
	// The only places a release may write a file to, besides the programs.
	releaseFileRE   = regexp.MustCompile(`^/etc/(systemd/system/otono[a-z0-9-]*\.(service|socket|timer)|tmpfiles\.d/otono[a-z0-9-]*\.conf)$`)
	releaseInstalls = map[string]bool{"Installing": true, "Installing dependencies": true, "Installing weak dependencies": true, "Upgrading": true}
)

// ownPackages are the packages install.sh puts on a server like this one, by this agent's version of
// it; with kind (--all, --panel-only) those of that kind of server.
func ownPackages(kind ...string) ([]string, error) {
	script, err := deploy.NodeFiles.ReadFile("install.sh")
	if err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp("/run", "otono-packages-") // 0700, root
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "install.sh")
	if err := os.WriteFile(path, script, 0600); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, "bash", append([]string{path, "--packages"}, kind...)...).Output()
	if err != nil {
		return nil, fmt.Errorf("the list of packages: %w", err)
	}
	return packageNames(string(out))
}

func packageNames(text string) ([]string, error) {
	names := strings.Fields(text)
	if len(names) == 0 {
		return nil, errors.New("the list of packages is empty")
	}
	for _, name := range names {
		if !releasePackageRE.MatchString(name) {
			return nil, fmt.Errorf("the list of packages holds %q", name)
		}
	}
	return names, nil
}

// writeReleaseFiles is "otono-agent release-files DIR", run on the new agent by the old one: DIR/packages
// and, under DIR/files, each service file at its path.
func writeReleaseFiles(dir string) error {
	names, err := ownPackages()
	if err != nil {
		return err
	}
	files := map[string][]byte{}
	for path, name := range map[string]string{
		"/etc/systemd/system/otono-agent.service": "otono-agent.service",
		"/etc/tmpfiles.d/otono.conf":              "otono-tmpfiles.conf",
	} {
		if files[path], err = deploy.NodeFiles.ReadFile(name); err != nil {
			return err
		}
	}
	if !isNode() {
		files["/etc/systemd/system/otonod.service"] = deploy.PanelUnit
	}
	for path, data := range files {
		target := filepath.Join(dir, "files", path)
		if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
			return err
		}
		if err := os.WriteFile(target, data, 0600); err != nil {
			return err
		}
	}
	return os.WriteFile(filepath.Join(dir, "packages"), []byte(strings.Join(names, "\n")+"\n"), 0600)
}

// prepareRelease lets the staged agent write out its files and installs the packages this release is the
// first to need. The panel still runs then, so a failure here changes nothing but packages.
func prepareRelease(payload map[string]any, stage string) ([]string, error) {
	// From the programs' folder: /var may be mounted noexec.
	if err := copyBinary(filepath.Join(stage, "bin", "otono-agent"), nextAgent); err != nil {
		return nil, err
	}
	defer os.Remove(nextAgent)
	dir := filepath.Join(stage, "system")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	if out, err := runFor(2*time.Minute, nextAgent, "release-files", dir); err != nil {
		return nil, fmt.Errorf("the new agent does not run here: %s", lastLines(out, 3))
	}
	raw, err := os.ReadFile(filepath.Join(dir, "packages"))
	if err != nil {
		return nil, err
	}
	next, err := packageNames(string(raw))
	if err != nil {
		return nil, err
	}
	have, err := ownPackages()
	if err != nil {
		return nil, err
	}
	missing := slices.DeleteFunc(newPackages(have, next), func(name string) bool {
		_, err := runFor(30*time.Second, "rpm", "-q", "--whatprovides", name)
		return err == nil
	})
	if len(missing) == 0 {
		return missing, nil
	}
	jobStep(payload, "installing %s", strings.Join(missing, ", "))
	serverToolMu.Lock()
	defer serverToolMu.Unlock()
	// Removing or replacing a package of the server is refused: that is for the administrator.
	if _, err := dnfGuarded(30*time.Minute, releaseInstalls, append([]string{"install"}, missing...)...); err != nil {
		return nil, fmt.Errorf("the packages this release needs could not be installed, so the update did not start: %w", err)
	}
	return missing, nil
}

// newPackages are the ones only the new release lists. One that both list and the server lacks was
// taken off on purpose (firewalld beside CSF) or replaced (another MariaDB): it stays off.
func newPackages(have, next []string) []string {
	out := []string{}
	for _, name := range next {
		if !slices.Contains(have, name) && !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	return out
}

// installReleaseFiles puts the files under staged/ to their places below root ("" on a server), with a
// copy of the old ones in backup, and returns what undoes it, also after an error. A link in such a
// place (a masked service) is the administrator's and stays. Drop-ins (*.d) are never touched.
func installReleaseFiles(staged, backup, root string, reload func()) (undo func(), err error) {
	type saved struct {
		path string
		data []byte // nil: the file is new
		mode os.FileMode
	}
	changed := []saved{}
	undo = func() {
		for _, old := range changed {
			var err error
			if old.data == nil {
				err = os.Remove(old.path)
			} else {
				err = writeFileAtomic(old.path, old.data, old.mode)
			}
			if err != nil {
				log.Printf("restore %s: %v", old.path, err)
			}
		}
		if len(changed) > 0 {
			reload()
		}
	}
	err = filepath.WalkDir(staged, func(source string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		rel, err := filepath.Rel(staged, source)
		if err != nil {
			return err
		}
		path := "/" + filepath.ToSlash(rel)
		if !releaseFileRE.MatchString(path) || !entry.Type().IsRegular() {
			return fmt.Errorf("the release holds an unexpected file %s", path)
		}
		data, err := os.ReadFile(source)
		if err != nil {
			return err
		}
		target := filepath.Join(root, path)
		old := saved{path: target}
		if info, statErr := os.Lstat(target); statErr == nil {
			if !info.Mode().IsRegular() {
				log.Printf("%s is not a plain file: left as it is", target)
				return nil
			}
			if old.data, err = os.ReadFile(target); err != nil {
				return err
			}
			if string(old.data) == string(data) {
				return nil
			}
			old.data, old.mode = append([]byte{}, old.data...), info.Mode().Perm()
			if err := writeFileAtomic(filepath.Join(backup, filepath.Base(target)), old.data, 0600); err != nil {
				return err
			}
		} else if !os.IsNotExist(statErr) {
			return statErr
		}
		if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
			return err
		}
		if err := writeFileAtomic(target, data, 0644); err != nil {
			return err
		}
		changed = append(changed, old)
		return nil
	})
	if err != nil {
		return undo, fmt.Errorf("the service files: %w", err)
	}
	if len(changed) > 0 {
		reload()
	}
	return undo, nil
}

// reloadSystemFiles makes systemd read changed service files and makes the folders of tmpfiles.d.
func reloadSystemFiles() {
	if out, err := runFor(time.Minute, "systemctl", "daemon-reload"); err != nil {
		log.Printf("systemctl daemon-reload: %s", lastLines(out, 2))
	}
	if out, err := runFor(time.Minute, "systemd-tmpfiles", "--create", "/etc/tmpfiles.d/otono.conf"); err != nil {
		log.Printf("systemd-tmpfiles: %s", lastLines(out, 2))
	}
}
